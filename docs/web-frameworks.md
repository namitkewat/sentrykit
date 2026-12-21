# Web frameworks

**In one minute.**

- `@protect` guards an HTTP handler with the same decorator that guards every other function.
  The framework contributes one small object, a **context provider**.
- The provider establishes who is calling when a request starts, releases that when it ends,
  and renders a refusal as an HTTP response.
- Your application says *who* the caller is. The grant store says *what they may do*.
- By default a value the caller may not pass is rejected and their own default fills the gap,
  so the route still returns its ordinary response.
- A call that cannot proceed at all maps to one HTTP status per error, identically on FastAPI
  and Flask.

**Read this when** you are putting sentrykit in front of FastAPI or Flask routes.
**Before it:** [Cedar in five minutes](cedar-primer.md), [Quickstart](quickstart.md) and
[Concepts](concepts.md). **After it:** [Agent tooling](agents.md) and
[Policies & patterns](policies.md).

A context provider does exactly two things:

1. **Establishes** [ambient context](glossary.md#ambient-context) at the request boundary. It
   turns the framework's request into a [principal](glossary.md#principal) (via your auth)
   and an environment (`channel`, `request_id`), and releases both when the request ends.
   *Ambient* means the two are held for the length of the request, so no function has to
   pass them along.
2. **Renders** a refusal as an HTTP response carrying the `_authz`
   [envelope](glossary.md#envelope), the report of what was decided.

Everything between those two points — the gate, argument filtering, default injection,
validation, the audit record — is the framework-agnostic core, unchanged.

That core is one path, and every call takes it. The caller proposes a call. `@protect` puts
it to the gate, where Cedar allows or denies it. The argument layer then filters the proposed
arguments, fills in defaults and validates the result. The function runs, and its result goes
back to the caller with the `_authz` envelope. Where an audit sink is configured, a record of
the decision is written before the function runs.

[Concepts](concepts.md#the-pipeline) draws this path, step by step.

```bash
pip install "sentrykit[fastapi]"
pip install "sentrykit[flask]"
```

## FastAPI

```python
from fastapi import FastAPI
from starlette.requests import Request

from sentrykit import install, protect
from sentrykit.integrations.fastapi import FastAPIProvider, protect_app
from sentrykit.stores.memory import InMemoryGrantStore

store = InMemoryGrantStore()          # seed roles and constraints into this
provider = FastAPIProvider(
    identify=lambda request: request.headers.get("x-user"),
    grants=store,
)
install(POLICY_TEXT, grant_store=store, context_provider=provider)

app = FastAPI()
protect_app(app, provider=provider)


@protect(action='Action::"orders.search"', resource='Tool::"orders"')
def search_orders(region: str, limit: int) -> dict[str, object]:
    return {"region": region, "limit": limit}


@app.get("/orders")
def list_orders(region: str | None = None) -> dict[str, object]:
    proposed = {"region": region} if region is not None else {}
    return search_orders(**proposed)
```

The route declares `region: str | None = None` and forwards only what the caller actually sent.
That is deliberate. An argument the caller omitted is the one policy fills in from their
defaults, so a route that substituted its own value first would leave nothing to inject. An
absent argument has to stay expressible at the boundary.

The bounds those defaults sit inside come from the principal's
[grants](glossary.md#grant), the per-principal data the grant store holds. A reviewed policy
may also declare an [argument ceiling](policies.md#argument-ceilings), the widest value
anybody may pass for an action, and the ceiling intersects with the grants.

`protect_app` does two things, and each is available on its own:

| Call | What it adds |
| --- | --- |
| `protect_app(app, provider=...)` | Both of the below. |
| `app.add_middleware(SentrykitMiddleware, provider=...)` | Establishment for every request. |
| `install_error_handlers(app, provider)` | One handler per sentrykit error. |

### Establish in middleware, or in an `async` dependency — never in a sync one

`SentrykitMiddleware` is pure ASGI. It establishes before calling the rest of the stack and
releases in a `finally`, so the principal reaches **both** `async def` and `def` routes. A
sync route runs in an AnyIO worker thread, and `anyio.to_thread.run_sync` copies the context
into it.

For an app that governs only part of its surface, `context_dependency()` is the route-scoped
form:

```python
from fastapi import Depends
from sentrykit.integrations.fastapi import context_dependency

@app.get("/orders", dependencies=[Depends(context_dependency())])
def list_orders() -> dict[str, object]: ...
```

> **Warning: a synchronous dependency cannot establish context.** A `def` dependency runs in
> its own AnyIO worker thread with a *copy* of the context. Its `establish()` is discarded the
> moment it returns, and every protected call downstream then fails closed: with no principal,
> the call is denied. sentrykit ships no sync-dependency form, so there is nothing to reach
> for by mistake — but if you write your own establishment hook, it must be `async`.

One further difference: the dependency's teardown unwinds *below* Starlette's
`ExceptionMiddleware`, so ambient context is already released by the time a refusal is
rendered. That costs nothing, because refusals are rendered from the exception rather than from
ambient state.

> **Note: do not declare a `response_model` on a governed route.** The engine attaches the
> `_authz` envelope to the returned mapping. A `response_model` validates the return value
> against a schema that does not mention `_authz` and strips it.

## Flask

```python
from flask import Blueprint, Flask, request

from sentrykit import install
from sentrykit.integrations.flask import FlaskProvider, protect_app

provider = FlaskProvider(
    identify=lambda request: request.headers.get("x-user"),
    grants=store,
)
install(POLICY_TEXT, grant_store=store, context_provider=provider)

app = Flask(__name__)
protect_app(app, provider=provider)


@app.get("/orders")
def list_orders() -> dict[str, object]:
    proposed = {}
    region = request.args.get("region")
    if region is not None:
        proposed["region"] = region
    return search_orders(**proposed)
```

`protect_app` registers four things:

- a `before_request` hook that establishes;
- an `after_request` hook that adds the narrowing headers, `x-sentrykit-narrowed` and
  `x-sentrykit-narrowed-arguments`, when a call in the request was narrowed;
- a `teardown_request` hook that releases;
- the error handlers.

Flask runs them in the order `before_request → view → errorhandler → teardown_request`, so a
refusal is rendered while the principal is still ambient and released immediately afterwards.

### Governing one blueprint

`protect_blueprint` scopes all four to a single blueprint, so an ungoverned surface can live
beside a governed one under the same app:

```python
from sentrykit.integrations.flask import protect_blueprint

api = Blueprint("api", __name__, url_prefix="/api")
protect_blueprint(api, provider=provider)
app.register_blueprint(api)
```

Routes outside `api` never see the hooks.

## Identity: you supply the id, the grant store supplies the authority

The `identify` callback receives the framework's request and returns one of:

| Return value | Meaning |
| --- | --- |
| `str` | A principal id, read as `User::"<id>"` and resolved through `GrantStore.get_principal`. The whole string is the id: it is never parsed as a Cedar uid, so a username of `Role::"admin"` is a user with an odd name, not the role. |
| `EntityRef` | The same, with the entity type named explicitly. |
| `Principal` | Used as-is. The escape hatch for an app with no grant store. |
| `None` | Unauthenticated. Nothing is established, and every protected call in the request fails closed. |

That split is the point. Your web layer answers *who is this*; the grant store answers *what
may they do* — roles, group edges, per-argument constraints and expiries, all resolved before
the principal reaches the decision path. Neither half needs to know about the other.

An id the store has never heard of behaves exactly like no id at all. The request proceeds
unauthenticated and is refused at the first protected call, which is a refusal the caller can
be shown rather than a stack trace at the boundary.

A provider built from a [DSN](glossary.md#dsn) — a `scheme://` string that names a plugin,
here `fastapi://` or `flask://` — has no application auth to call into, so it reads a header
instead: `x-sentrykit-principal` by default, or `?header=x-user`. That suits an example app or a
service behind a gateway that has already authenticated the caller, and nothing else.

That header-reading provider is something you choose, never something you arrive at. Wiring
an application with no provider passed and none installed is a `ConfigurationError`. The
alternative would be to fall back to trusting a header, and an application that wired its
real `identify` one line too late would be served by that instead.

`identify` is an ordinary function, not a coroutine — the principal is established before the
request is handled. It may refuse the request itself: on FastAPI, an `HTTPException` raised
from it is answered with that status rather than a 500.

A provider built with no `identify` says so, once, when it is constructed:

```text
WARNING sentrykit.integrations: FastAPIProvider was built without identify=, so its own
fallback decides who the caller is, and that fallback ends at the request-supplied
'x-sentrykit-principal': whoever can set that is authorized as the principal they name, with
that principal's roles and grants. Pass identify= to resolve identity from the application's
own authentication.
```

It is one line at wiring time, not one per request, and it does not appear at all once
`identify=` is given. Whether a request-supplied principal is acceptable depends on what sits
in front of your service, which is a judgement only you can make — the warning exists so that
you make it, rather than inherit it from a default.

## What the provider establishes

| Key | Value |
| --- | --- |
| `channel` | `"http"`. Policies read it as `context.channel`, so a rule can say *not over HTTP*. |
| `request_id` | The caller's `X-Request-ID` when they send one, otherwise a fresh UUID4. Shared by the decision, the operational logs and the audit record. |

Anything else your policies need — auth strength, tenant, a break-the-glass flag — comes from
the `environment` callback, which is merged on top:

```python
FastAPIProvider(
    identify=...,
    environment=lambda request: {"auth_strength": request.headers.get("x-auth-strength", "weak")},
)
```

Whatever an `environment` callback returns, a policy can read — so it has to come from
something the caller cannot set. The header above is only safe behind a gateway that
overwrites it; read straight from a client it lets anyone claim `strong`. The same goes for
`request_id`, which is the caller's `X-Request-ID` when they send one: it is a label for
tracing, and a policy must never decide anything on it.

## Refusals

Most rejected arguments never reach a status code. Under the default `arg_handling="lenient"`
an over-broad value is rejected, the principal's own default fills the gap, and the route
returns its ordinary response with the rejections named in the `_authz` envelope. The statuses
below are for a call that cannot proceed at all.

Every sentrykit error maps to one status, identically on both frameworks:

| Error | Status |
| --- | --- |
| `AuthzDenied`, `NoContext`, `ReservedKey` | **403** |
| `ArgumentRejected`, `NoValidArguments`, `DefaultUnavailable`, `SignatureDefaultRejected`, `UnrepresentableValue` | **400** |
| `ValidationFailed` | **422** |
| `BudgetExceeded` | **429**, with a `Retry-After` header |
| `ConfigurationError`, `AuditUnavailable`, any other `SentrykitError` | **500** |

A missing principal is a 403 rather than a 401 on purpose: sentrykit is not the authenticator
and has no `WWW-Authenticate` challenge to offer, so claiming otherwise would send callers to a
scheme it knows nothing about.

A [declared budget](policies.md#budgets) is a policy's limit on how much of an action may be
spent in a window. A call over one is the one refusal that waiting fixes, so it is the one
that says how long. The response is a 429 whose `Retry-After` header is the number of whole
seconds until the budget's window resets, and the same number is in the body as
`retry_after_seconds`:

```json
{
  "detail": "The budget for action Action::\"refunds.issue\" is spent for now; it resets in 43200 second(s).",
  "error": "BudgetExceeded",
  "_authz": {
    "decision": "deny",
    "reason": "The budget for action Action::\"refunds.issue\" is spent for now; it resets in 43200 second(s).",
    "action": "Action::\"refunds.issue\"",
    "resource": "Resource::\"refunds.issue\"",
    "retry_after_seconds": 43200
  }
}
```

Nothing in it says how much of the budget has been spent, at any verbosity: for a shared
budget that is other callers' activity. `verbose` adds the limit and the window, and `debug`
adds the id of the policy that declares the budget. With `verbosity="off"` the body is the
status phrase and the header is left out too.

For every other refusal the body is:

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

`verbosity` trims a refusal the way it trims the success envelope, and it is the verbosity
the *decision* ran under — a per-action override and a governor built with its own settings
both reach the refusal body:

| Verbosity | Refusal body |
| --- | --- |
| `off` | `{"detail": "Forbidden"}` — the status phrase and nothing else. No `error`, no `_authz`. |
| `summary` | The decision, the reason, the action and resource, and the *names* and reasons of rejected arguments, with the grant or policy each rule came from. No values. |
| `verbose` | Adds the `allowed` set a caller needs in order to retry, and the input pydantic rejected. |
| `debug` | Adds `determining_policies` and the Cedar engine errors behind a refusal. |

`redaction` applies here too. An argument's constraint may carry an allow-set (the values it
may take), a deny-set (the values it may not), a pattern and numeric bounds. For an argument
marked `Sensitive`, the rejected input and the values of its allow-set, deny-set and pattern
are shown as `[redacted]`, and the pattern is left out of the reason; bounds are still shown.

Refusal bodies are built **from the exception**, never from ambient state. A sync route runs in
a worker thread whose context copy is discarded on return, so `last_envelope()` is simply empty
by the time a handler runs — and every sentrykit error already carries the structured detail
the envelope needs.

## Protecting a route directly

`@protect` goes **under** the route decorator, so the framework registers the protected
function:

```python
@app.get("/orders/{order_id}")
@protect(action="orders.read",
         resource=lambda arguments: EntityRef("Order", arguments["order_id"]))
def read_order(order_id: str, request: Request, db: Session = Depends(get_db)) -> dict: ...
```

The other way round, the framework registers the *unprotected* function and the route runs
with no authorization at all — nothing can warn you, because `@protect` is handed a function
that works.

Three things about that example:

- **The resource is the one the call names.** `resource=` takes a function of the arguments.
  A fixed resource on a route that takes an id authorizes the fixed one and then serves
  whichever id the caller sent. The function returns an `EntityRef`, where the type is written
  by you and the id comes from the call. Text is refused, because a uid (Cedar's `Type::"id"`
  name for an entity) assembled from what the caller sent would let the caller pick the type.
- **What the framework injects is not an argument.** `request` and `db` are passed through to
  your function and appear nowhere else — not in `context.args`, not in the audit record, not
  in the envelope. That is recognised for any parameter annotated with a Starlette, FastAPI,
  Flask or Werkzeug type, and for FastAPI's `Depends`, `Security`, `Header` and `Cookie`.
  Mark your own with `Annotated[T, Injected]`. Query, path and body parameters are the
  caller's proposal and are governed as usual.
- **FastAPI fills in defaults before your function is called**, so sentrykit sees every
  parameter as supplied. A policy default therefore only applies to a parameter the framework
  hands over as `None`; declare the parameter `T | None = None` where you want policy, rather
  than the signature, to supply the value.

## Protected callables that are not routes

This is the part that makes the decorator worth having. The gate is on the **callable**, not on
the URL:

```python
@protect(action='Action::"orders.summarize"', resource='Tool::"orders"')
def summarize_orders() -> dict[str, object]:
    return desk.order_summary()


@app.get("/orders/summary")          # this route is NOT protected
def summary() -> dict[str, object]:
    return summarize_orders()        # this call is
```

The handler mentions no authorization at all. `summarize_orders` is authorized against the same
ambient principal the provider established, whether it is called from a route, from a service
layer three frames deeper, or from a background job.

`desk` there is the shipped example's own data layer — a seeded SQLite database the four
examples share, which is what lets a narrowed argument change the answer rather than only the
envelope. It knows nothing about sentrykit, and sentrykit knows nothing about it: a protected
callable is an ordinary function that happens to be governed, and the body below the decorator
is yours.

> **Warning: thread-pool offload needs `bind_context`.** Ambient context follows `await` and
> `asyncio.to_thread`, and the frameworks' own sync-route offload. It does **not** follow a
> bare `ThreadPoolExecutor.submit`. Wrap those calls with `sentrykit.bind_context(fn, *args)`,
> or the principal is lost and the call fails closed.

## The lifecycle rule: establish at the boundary, release at teardown

Both providers release the context they established — `SentrykitMiddleware` in a `finally`,
`FlaskProvider` in `teardown_request`. This is correctness, not tidiness.

Flask serves a request on a pooled worker thread, and its test client serves one in the
caller's own context. Without the release, the `ContextVar` established for request *N* is
still ambient after it ends — and anything running on that thread outside a request, a
background task or a scheduled job, would then act as request *N*'s principal.

`release()` is total: it resets the scope when there is one, clears the context outright when
there is not, and drops the last envelope either way. If you drive the hooks by hand, always
pair them:

```python
scope = provider.establish(request)
try:
    ...
finally:
    provider.release(scope)          # always, including on the error path
```

## Wiring by DSN

Both providers are registered under the `sentrykit.context_providers` entry-point group, the
standard way an installed Python package advertises a plugin. So a process can be configured
entirely from strings:

```python
install(policy_source="file://./policies", grant_store="memory://", context_provider="fastapi://")
```

`Governor.context_provider` then holds the result, which is where `SentrykitMiddleware(app)`,
`context_dependency()` and `protect_app(app)` look when you give them no provider of their own.
A third-party framework adapter publishes into the same group and is reachable the same way —
see [Plugins & extensions](plugins.md).

> **Note: `protect_app` resolves its provider when you call it.** On both frameworks
> `protect_app` (and Flask's `protect_blueprint`) settle which provider they wire at the
> moment they are called, so `install(context_provider=...)` must come first — or pass
> `provider=` yourself. Calling it with neither is an error rather than a silent default. Only
> FastAPI's `SentrykitMiddleware` and `context_dependency()`, added by hand with no provider,
> look the installed one up on each request.

## Runnable examples

`examples/fastapi_app/` and `examples/flask_app/` are one orders-and-refunds desk built twice.
Seven routes, seven protected callables, three principals, one `service.py` with no framework
import in it, one set of grant data, and one reviewed policy directory — shared verbatim
between the two apps, down to the URLs. Only the boundary wiring differs: `protect_app` over
the whole FastAPI app, `protect_blueprint` over a Flask blueprint. Diffing the two directories
is the shortest available account of how much of an application the framework choice touches.

Policy *logic* is loaded off disk rather than handed over as a string, which is what puts the
argument ceiling under review beside the `permit` it hangs on:

```python
install(
    policy_source=FilesystemPolicySource(POLICY_DIR),
    grant_store=store,
    context_provider=provider,
)
```

`policies=` and `policy_source=` are mutually exclusive, so moving to files moves *all* the
policy logic out of Python. Grants — roles, entity edges, per-argument constraints — stay in
the store, which is the half an admin surface may mutate.

```bash
pixi run -e web run-fastapi     # serves on http://127.0.0.1:8000
pixi run -e web run-flask       # serves on http://127.0.0.1:5000
```

Before either app starts serving it drives 22 requests through its own framework's test client
and prints one line each, so the whole decision surface is readable before you type a `curl`.
Both call `configure(verbosity="verbose")`, so the `_authz` envelope carries processed values,
applied defaults and rejection reasons; a service in production would leave that at `summary`.
sentrykit logs `Argument dropped by policy` once per rejected value, so seven of those land on
stderr ahead of the table. After the table each app reads five orders as two of the principals
and prints what each read was decided against; that second table is under
[One route, decided against the order each request names](#one-route-decided-against-the-order-each-request-names).

```
#   who    request                                                            code  what the policy did
--  -----  -----------------------------------------------------------------  ----  --------------------
1   alice  GET  /orders/status                                                200   allowed
2   alice  GET  /orders/summary                                               200   allowed
3   alice  GET  /orders                                                       200   defaulted: region='eu' limit=10
4   alice  GET  /orders?region=cn&limit=5                                     200   narrowed: region='cn' rejected (allow-set, alice-region), refilled with 'eu'
5   alice  GET  /orders?limit=500&status=open                                 200   narrowed: limit=500 rejected (maximum, alice-limit), refilled with 10 | defaulted: region='eu'
6   dana   GET  /orders?limit=500&status=open                                 200   narrowed: limit=500 rejected (maximum, support-may-search), refilled with 25 | defaulted: region='eu'
7   alice  GET  /orders/ord-0003                                              200   allowed
8   bob    GET  /orders/ord-0003                                              403   denied: The policy denied action Action::"orders.read".
9   bob    POST /orders/export {"fmt":"csv"}                                  200   allowed
10  bob    POST /orders/export {"scope":"open"}                               200   defaulted: fmt='csv'
11  bob    POST /orders/export {"fmt":"xml","scope":"open"}                   200   narrowed: fmt='xml' rejected (deny-set, bob-fmt), refilled with 'csv'
12  bob    POST /orders/export {"fmt":"xml"}                                  400   NoValidArguments: Every supplied argument was rejected by policy.
13  bob    POST /orders/export {"fmt":"pdf"}                                  403   denied: The policy denied action Action::"orders.export".
14  bob    GET  /orders                                                       403   denied: The policy denied action Action::"orders.search".
15  alice  POST /refunds {"order_id":"ord-0007","amount":100,"region":"uk"}   200   allowed
16  alice  POST /refunds {"order_id":"ord-0007","amount":750,"region":"uk"}   403   denied: The policy denied action Action::"refunds.issue".
17  alice  POST /refunds {"order_id":"ord-0007","amount":900,"region":"eu"}   200   narrowed: amount=900 rejected (maximum, alice-amount), refilled with 50
18  alice  POST /refunds {"order_id":"ord-0007","amount":5000,"region":"eu"}  403   denied: The policy denied action Action::"refunds.issue".
19  dana   POST /refunds {"order_id":"ord-0007","amount":5000,"region":"eu"}  200   allowed
20  alice  POST /refunds {"order_id":"refund-me","amount":100,"region":"eu"}  400   DefaultUnavailable: Argument 'order_id' is required and no policy default is configured.
21  dana   POST /refunds/rf-0002/approve                                      200   allowed
22  alice  POST /refunds/rf-0002/approve                                      403   denied: The policy denied action Action::"refunds.approve".
```

Authentication is a stub — the `x-user` header names the principal — which is the seam a real
app replaces with its session, its bearer token or its gateway's assertion. Nothing below the
`identify` callback changes when it does.

### Who the three principals are

No policy file names a person. Roles, entity edges (the
[parent links](cedar-primer.md#entities-and-in) that Cedar's `in` follows) and per-argument
constraints are all grant data:

| Principal | Role | Place in the graph | Argument constraints |
| --- | --- | --- | --- |
| `alice` | `support` | `Team::"eu-support"` → `Division::"emea"` → `Project::"orders-eu"` | search: `region` ∈ {`eu`,`uk`} default `eu`; `limit` ≤ 50 default `10`. refunds: `order_id` matching `ord-[0-9]{4}` with **no default**; `amount` 1–750 default `50`; `region` ∈ {`eu`,`uk`} default `eu` |
| `bob` | `auditor` | `Team::"us-support"` → `Division::"amer"` → `Project::"orders-us"` | export: `fmt` ∉ {`xml`} default `csv` |
| `dana` | `admin`, which has `Role::"support"` as a parent | `Team::"eu-support"` → `Division::"emea"` → `Project::"orders-eu"` | search: `limit` default `25`, with **no bound of her own**; `region` default `eu` |

Between them the grant data uses the whole constraint vocabulary — allow-set, deny-set,
pattern, minimum, maximum, default — at least once each.

The orders are in the graph as well. Every order on the desk is an entity under the project
that holds its region: `eu` and `uk` orders in `Project::"orders-eu"`, `us` orders in
`Project::"orders-us"`. So alice and dana may read the EU and UK orders, bob may read the US
ones, and each is refused the other project's. A read is
[decided per order](#one-route-decided-against-the-order-each-request-names), against the one
the request names.

### The ceiling is reviewed text, and it can only narrow

Flows 5 and 6 are the identical request from two people, and they are the pair to read twice.
`policies/10-orders.cedar` declares an [argument ceiling](policies.md#argument-ceilings) on the
permit that lets support search:

```cedar
@id("support-may-search")
@constraints("{\"limit\": {\"maximum\": 100}}")
permit (
  principal in Role::"support",
  action == Action::"orders.search",
  resource == Tool::"orders"
);
```

`@constraints` is a **Cedar policy annotation, not a Python decorator**: text carried on the
policy, parsed when the directory loads. It grants nobody anything. It states the widest value
*anybody* reaching this permit may pass, and it **intersects** with whatever the grant store
holds for the caller — so a grant can tighten it and can never loosen it.

Alice's own grant caps `limit` at 50, which is tighter than the reviewed 100, so hers is the
bound that bites and the rejection names her grant:

```bash
curl -s 'localhost:8000/orders?limit=500&status=open' -H 'x-user: alice'
# {"region":"eu","limit":10,"status":"open","count":10, ...,
#  "_authz":{"decision":"allow","processed":{"status":"open","region":"eu","limit":10},
#            "rejected":[{"name":"limit","rule":"maximum",
#                         "reason":"Value is above the maximum of 50",
#                         "policy":"alice-limit","value":500}],
#            "defaults_applied":{"region":"eu","limit":10},
#            "narrowed":true,"narrowed_arguments":["limit"],
#            "guidance":"This result is valid and was served. ..."}}
```

Dana's grant sets no maximum at all — only a default — so the reviewed ceiling is her only
bound, and the rejection names the reviewed policy instead:

```bash
curl -s 'localhost:8000/orders?limit=500&status=open' -H 'x-user: dana'
# {"region":"eu","limit":25,"status":"open","count":25, ...,
#  "_authz":{"decision":"allow","processed":{"status":"open","limit":25,"region":"eu"},
#            "rejected":[{"name":"limit","rule":"maximum",
#                         "reason":"Value is above the maximum of 100",
#                         "policy":"support-may-search","value":500}],
#            "defaults_applied":{"limit":25,"region":"eu"},
#            "narrowed":true,"narrowed_arguments":["limit"],
#            "guidance":"This result is valid and was served. ..."}}
```

**She asked for 500, the ceiling is 100, and she ran with 25.** That is the whole of
reject-and-refill in one line: the value she may not pass was thrown away and her own default
was put in the gap. The result is her default and has no relationship to the bound that refused
it — nothing was trimmed to 100, and nothing ever is. Grants filter before ceilings, so
whichever of the two bounds is tighter is the one that reports.

### Several arguments decided in one call

Flow 5 above is also where the three parts of the argument layer are visible side by side, in
one envelope:

- `rejected` names `limit=500`, the rule that refused it and the policy that carried the rule;
- `defaults_applied` names both the refill for `limit` and the injection for `region`, which
  the caller never proposed at all;
- `processed` is what policy decided and passed — `status` passed through untouched,
  because no constraint governs it.

The contrast between those three arguments is the design rule worth copying, and it lives in
the signature: `search_orders(region: str, limit: int, status: str = "open")`. `region` and
`limit` are values policy decides, so they carry no Python default and stay omittable; a Python
default would fill the hole before a policy default could reach it. `status` is the caller's
own business, so Python answers for it and the policy layer never sees it.

That is a rule about which default you want to win, not a rule you have to get right for the
bound to hold. **A governed parameter's Python default answers to the same constraint as a
policy default.** Write `search_orders(region: str = "us", limit: int = 1000)` under a ceiling
of `limit: {maximum: 100}` and a call asking for 500 is refused with a 400 —
`SignatureDefaultRejected`, naming `limit`, the rule, and the reviewed policy that set it:

```json
{"detail": "Argument 'limit' has no value that may be used: Value is above the maximum of 100",
 "error": "SignatureDefaultRejected",
 "_authz": {"decision": "deny",
            "reason": "Argument 'limit' has no value that may be used: Value is above the maximum of 100",
            "rejected": [{"name": "limit",
                          "reason": "Value is above the maximum of 100",
                          "policy": "orders-search-ceiling"}]}}
```

Had that default been `10` instead, the call would run on it, and the envelope would name the
parameter in `signature_defaults` so the value's provenance is not a guess. The reason this
matters more than it looks: the alternative is a bound exceeded *upward*. Alice asks for 500,
the ceiling says 100, her value is thrown away — and a signature default of 1000 would hand her
*more* than she asked for, behind an envelope reporting a clean narrow.

### Two rules that read more than the principal

`policies/20-refunds.cedar` permits support to issue refunds unconditionally and then puts two
narrow `forbid` rules over it. A `forbid` that matches denies the call
[whatever any `permit` says](cedar-primer.md#three-rules-of-the-engine). Each of the two
decides on something no per-argument rule could express.

**One argument together with the principal.** `refunds-above-the-desk-limit-need-an-admin`
refuses anything over 1000 from a caller who is not an admin. Flows 18 and 19 are the same
request from two people:

```bash
curl -s -i -X POST localhost:8000/refunds -H 'x-user: alice' \
     -H 'content-type: application/json' \
     -d '{"order_id":"ord-0007","amount":5000,"region":"eu"}'
# 403  {"detail":"The policy denied action Action::\"refunds.issue\".","error":"AuthzDenied", ...}

curl -s -X POST localhost:8000/refunds -H 'x-user: dana' \
     -H 'content-type: application/json' \
     -d '{"order_id":"ord-0007","amount":5000,"region":"eu"}'
# {"refund_id":"rf-0015","order_id":"ord-0007","amount":5000,"region":"eu","status":"pending"}
```

Dana is exempted by the rule's last clause because `Role::"admin"` has `Role::"support"` as a
parent, so one edge in the entity graph covers both populations.

**Two arguments against each other.** `no-large-cross-region-refunds` refuses anything over 200
booked outside `eu`. Flows 15 and 16 differ only in the amount, and each value is fine on its
own — 750 is inside alice's range of 1–750, and `uk` is one of her permitted regions — while
the pair is refused:

```bash
curl -s -X POST localhost:8000/refunds -H 'x-user: alice' \
     -H 'content-type: application/json' \
     -d '{"order_id":"ord-0007","amount":100,"region":"uk"}'    # 200

curl -s -i -X POST localhost:8000/refunds -H 'x-user: alice' \
     -H 'content-type: application/json' \
     -d '{"order_id":"ord-0007","amount":750,"region":"uk"}'    # 403
```

Nothing in either route compares `amount` to `region`, and nothing there asks who the caller
is. Cedar receives the whole proposal as `context.args` and answers about all of it at once, so
a cross-argument rule is policy text rather than a branch in a handler.

Flow 17 separates the two layers, which is easy to conflate: at `amount=900` the gate says yes,
because 900 is under the desk limit of 1000 — and alice's own grant then rejects the value and
refills it with 50.

Both refusals are **named** denies. A `forbid` that fires is
[*determining*](glossary.md#determining-policy): it is the policy that decided the request.
So at `verbosity="debug"` alice's envelope carries
`"determining_policies":["refunds-above-the-desk-limit-need-an-admin"]`. The refusals in flows
8 and 14 read the other way. No permit matched either request — none lets an auditor search,
and the one that lets bob read covers the orders in his own project, not the one flow 8 asks
for — so no policy was determining and `determining_policies` is empty even at `debug`. When
nothing permitted a call there is no rule to point at, and reporting one would be inventing it.

### Reject-and-refill from a deny-set, and the call with nothing left

Bob's `fmt` constraint is a deny-set with a default, the mirror image of an allow-set:
everything passes except what is named. Flow 11 proposes `xml` alongside a `scope` that
survives, so the rejection is refilled and the export runs:

```bash
curl -s -X POST localhost:8000/orders/export -H 'x-user: bob' \
     -H 'content-type: application/json' -d '{"fmt":"xml","scope":"open"}'
# {"job_id":"exp-0004","fmt":"csv","scope":"open","region":"eu","rows":81,"requested_by":"bob",
#  "_authz":{"decision":"allow","processed":{"scope":"open","fmt":"csv"},
#            "rejected":[{"name":"fmt","rule":"deny-set",
#                         "reason":"Value is explicitly denied","policy":"bob-fmt",
#                         "value":"xml"}],
#            "defaults_applied":{"fmt":"csv"},
#            "narrowed":true,"narrowed_arguments":["fmt"],
#            "guidance":"This result is valid and was served. ..."}}
```

Flow 12 proposes the same value **alone**, and is refused. Narrowing refines a proposal; it
does not rescue one, so a call in which nothing the caller sent survived is turned away rather
than rebuilt entirely from defaults:

```bash
curl -s -i -X POST localhost:8000/orders/export -H 'x-user: bob' \
     -H 'content-type: application/json' -d '{"fmt":"xml"}'
# 400  {"detail":"Every supplied argument was rejected by policy.",
#       "error":"NoValidArguments",
#       "_authz":{"decision":"deny",
#                 "reason":"Every supplied argument was rejected by policy.",
#                 "rejected":[{"name":"fmt","rule":"deny-set",
#                              "reason":"Value is explicitly denied","policy":"bob-fmt"}],
#                 "allowed":{"fmt":{"deny":["xml"],"policy":"bob-fmt",
#                                   "required":false,"has_default":true}}}}
```

That body is built from the exception rather than from a decision, which is why it names no
action and no resource — the gate had already said yes. The `allowed` block, which appears on
no permitted call's envelope, is what a caller needs in order to retry.

Flow 10 reaches the same `csv` by the other route: `fmt` is simply omitted, so it turns up in
`defaults_applied` and never in `rejected`. That distinction is worth preserving in anything
you build on the envelope — it is the difference between *the caller asked for something they
may not have* and *the caller asked for nothing*.

### The bare `@protect`, and a protected callable that is not a route

Flow 1 calls `desk_status`, which is decorated with a bare `@protect` — no `action=`, no
`resource=`. sentrykit derives both from the callable's import path, and the reviewed file
names the derived action verbatim:

```bash
curl -s localhost:8000/orders/status -H 'x-user: alice'
# {"desk":"orders","open":true,"open_orders":198,"pending_refunds":4,
#  "_authz":{"decision":"allow",
#            "action":"Action::\"examples.fastapi_app.service.desk_status\"",
#            "resource":"Resource::\"examples.fastapi_app.service.desk_status\"",
#            "principal":"User::\"alice\""}}
```

Convenient, and fragile in one specific way: renaming or moving the function changes the id the
policy has to match. Pass an explicit `action=` as soon as the policy is expected to outlive
the module layout.

Flow 2 is the one that shows what "action layer, not routing layer" buys. `/orders/summary` is
an ordinary route with no authorization on it; `summarize_orders()` inside it is protected, and
is decided against the same ambient principal the provider established:

```bash
curl -s localhost:8000/orders/summary -H 'x-user: alice'
# {"open_orders":198,"regions":{"eu":81,"uk":54,"us":63},"oldest_open":"ord-0319",
#  "_authz":{"decision":"allow","action":"Action::\"orders.summarize\"",
#            "resource":"Tool::\"orders\"","principal":"User::\"alice\""}}
```

The same function is governed identically when a service layer three frames deeper calls it, or
a background job does.

### One route, decided against the order each request names

Flows 7 and 8 are the same read from two people, and what decides them is Cedar's
[entity hierarchy](cedar-primer.md#entities-and-in), not a role. `read_order` declares what
it is authorized against as a function of the call, so each request is decided against the
order its URL names:

```python
def _the_order_named(arguments: Mapping[str, object]) -> EntityRef:
    return EntityRef("Order", str(arguments["order_id"]))


@protect(action='Action::"orders.read"', resource=_the_order_named)
def read_order(order_id: str) -> dict[str, object]: ...
```

Each order hangs off its project by one parent edge, seeded as data beside the grants by
`order_entities()` in each example's `policy.py`. Two permits in `policies/10-orders.cedar`
name only the far end of both chains:

```cedar
@id("project-members-may-read-project-orders")
permit (
  principal in Project::"orders-eu",
  action == Action::"orders.read",
  resource in Project::"orders-eu"
);

@id("us-project-members-may-read-us-project-orders")
permit (
  principal in Project::"orders-us",
  action == Action::"orders.read",
  resource in Project::"orders-us"
);
```

Alice reaches the first through `User → Team → Division → Project`, and bob reaches the second
through a chain of the same length. Neither policy mentions a team, a division, a person or an
order. Cedar walks the edges, and no route resolves any of it. After the flow table each app
reads five orders as the two of them, and prints the resource each response's `_authz` names:

```
who    request                code  decided against    what the policy did
-----  ---------------------  ----  -----------------  --------------------
alice  GET  /orders/ord-0003  200   Order::"ord-0003"  allowed
alice  GET  /orders/ord-0001  403   Order::"ord-0001"  denied: The policy denied action Action::"orders.read".
bob    GET  /orders/ord-0001  200   Order::"ord-0001"  allowed
bob    GET  /orders/ord-0003  403   Order::"ord-0003"  denied: The policy denied action Action::"orders.read".
alice  GET  /orders/ord-9999  403   Order::"ord-9999"  denied: The policy denied action Action::"orders.read".
```

`ord-0003` is booked in the EU and `ord-0001` in the US, so the first four rows are one route
giving each of them an allow and a refusal, on opposite orders — which is what shows the
hierarchy deciding and not the route. A refusal names the order that was asked for, because
that is the one that was decided.

The last row is an id the desk does not hold. It has no entity, so it is in no project, no
permit reaches it, and the gate refuses it before the callable is asked anything:

```bash
curl -s -i localhost:8000/orders/ord-9999 -H 'x-user: alice'
# 403  {"detail":"The policy denied action Action::\"orders.read\".",
#       "error":"AuthzDenied",
#       "_authz":{"decision":"deny",
#                 "reason":"The policy denied action Action::\"orders.read\".",
#                 "action":"Action::\"orders.read\"",
#                 "resource":"Order::\"ord-9999\""}}
```

That is the status and the body alice gets for `ord-0001`, apart from the resource — and the
resource is the id she sent. A 404 for one and a 403 for the other would tell anybody which
order ids exist; one refusal for both tells them nothing.

Each example directory's README carries the remaining flows — the `forbid` that reads the raw
proposal in flow 13, the pattern with no default to refill from in flow 20, and the admin
action in flows 21 and 22 — as one `curl` apiece, beside the bodies of the reads above.
