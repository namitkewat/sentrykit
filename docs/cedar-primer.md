# Cedar in five minutes

sentrykit asks Cedar, a policy language, whether a call may happen. This page is for someone
who has written `if user.role == "admin":` in a handler and has never seen a policy language.
It covers enough Cedar to read every policy in these docs, and stops there.

## What you already do, and what changes

You have probably written a function like this one:

```python
def search_orders(user, customer_id):
    if "support" not in user.roles:
        raise PermissionError("support staff only")
    if user.suspended:
        raise PermissionError("account suspended")
    return find_orders(customer_id)
```

The two `if` lines are authorization rules, and they work. The trouble comes with the tenth
handler. The same lines are copied into each one, a reviewer has to open every function to
learn who may do what, and nothing records that a check ran.

Here are the same two rules as Cedar *policies*. A policy is one rule, written as text, in a
file that sits beside your code:

```cedar
@id("support-may-search-orders")
permit (
  principal in Role::"support",
  action == Action::"tool.search_orders",
  resource == Tool::"orders"
);

@id("suspended-principals-are-forbidden")
forbid (principal, action, resource)
when { principal has suspended && principal.suspended };
```

The handler keeps its work and loses its `if` lines:

```python
@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str):
    return find_orders(customer_id)
```

The syntax is explained below. First, what changed between the two approaches:

| | A check in each handler | A policy in a file |
| --- | --- | --- |
| Where the rule lives | Inside every function that needs it | In one `.cedar` file, with the other rules |
| Who can read it | Whoever reads the code of each handler | Anyone who can read the file: a reviewer, an auditor, a new teammate |
| How it changes | Every copy is edited | One rule is edited, in one reviewed diff |
| What proves it was applied | Nothing, unless each handler writes its own log | Every decision names the policies that decided it, and the audit record keeps those names |

## The four words of a request

Each time a protected function is called, Cedar is asked one question. The question is called
a *request*, and it has four parts:

| Word | The question it answers | In this example |
| --- | --- | --- |
| **principal** | Who is asking? | `User::"alice"` |
| **action** | What do they want to do? | `Action::"tool.search_orders"` |
| **resource** | What do they want to do it to? | `Tool::"orders"` |
| **context** | What else is true right now? | `channel` is `"agent"`, `args.region` is `"us"`, `args.limit` is `500` |

`Type::"id"` is how Cedar writes the name of a thing: a type, two colons, and an id in quotes.

You rarely build a request by hand. `@protect(action=..., resource=...)` names the action and
the resource, and a bare name is short for the full one: `action="orders.search"` means
`Action::"orders.search"`. The principal is whoever was established for the current call, as
in `establish(alice, channel="agent")`. The context is filled in for you: `context.channel` is
where the call came from, `context.now` is the time in seconds since 1970, and `context.args`
holds the arguments the caller proposed.

## A policy is a sentence

Read the first policy one line at a time:

| Line | Read it as |
| --- | --- |
| `@id("support-may-search-orders")` | This rule's name. sentrykit reports it when the rule decides a request. |
| `permit (` | Allow the request, if everything on the next lines is true of it. |
| `principal in Role::"support",` | The one asking is in the role `support`. |
| `action == Action::"tool.search_orders",` | They are asking to do exactly this. |
| `resource == Tool::"orders"` | They are asking to do it to exactly this. |
| `);` | The rule ends. |

Three terms describe its parts:

- The first word is the **effect**. There are only two: `permit` allows and `forbid` refuses.
- The part in parentheses is the **scope**. It has one slot each for the principal, the
  action and the resource. A slot holding only its own word, such as `principal`, fits anyone.
- `when { ... }` adds a **condition**. The policy applies only if the condition is true.

So the second policy reads: "Forbid any principal, any action, on any resource, when the
principal has an attribute called `suspended` and that attribute is true."

An *attribute* is a named value stored on a thing, like a field on an object. `has` asks
whether the attribute exists. It comes first in the condition because reading an attribute
that does not exist is an error and not `false`. Cedar skips a policy whose condition fails
that way and reports the error, and by default sentrykit refuses the call when that happens.

A policy **matches** a request when its scope fits and its condition is true.

## Three rules of the engine

Cedar checks every policy against the request and then applies three rules:

1. **No policy matches: deny.** Cedar starts from "no". You never write a rule that refuses
   everyone else.
2. **A `permit` matches: allow.**
3. **A `forbid` matches: deny, whatever any `permit` says.**

Here are four requests decided by the two policies above. Each one is for
`Tool::"orders"`:

| Who asks | What is true of them | Action | Answer | Decided by |
| --- | --- | --- | --- | --- |
| `User::"mallory"` | in `Role::"guest"` | `tool.search_orders` | deny | no policy matched |
| `User::"alice"` | in `Role::"support"` | `tool.search_orders` | allow | `support-may-search-orders` |
| `User::"alice"` | in `Role::"support"` | `tool.delete_orders` | deny | no policy matched |
| `User::"sam"` | in `Role::"support"`, `suspended` is `true` | `tool.search_orders` | deny | `suspended-principals-are-forbidden` |

The `permit` matches sam as well, and the `forbid` still wins. Change his `suspended` to
`false` and the `forbid` stops matching, so he is allowed like alice. Alice has no `suspended`
attribute at all, which is why the `forbid` never matches her.

Two things follow from the rules:

- **The order of policies does not matter.** Moving the `forbid` above the `permit` changes no
  answer.
- **A `forbid` never allows anything.** With only the `forbid` in the file, alice is denied:
  nothing permits her.

## Entities and `in`

An **entity** is anything Cedar knows by name: a user, a role, a team, an order. Every entity
has a type and an id, written `User::"alice"`. The principal, the action and the resource of a
request are all entities.

An entity can have attributes, such as `suspended`. It can also have **parents**, and it may
have several. Follow the parents upward and you get a hierarchy:

```text
User::"alice"      ->  Team::"eu-support"  ->  Division::"emea"  ->  Project::"orders-eu"
User::"bo"         ->  Team::"us-sales"
Order::"ord-0003"  ->  Project::"orders-eu"
Order::"ord-0900"  ->  Project::"orders-us"
```

Each arrow points from an entity to its parent. Alice is in the team `eu-support`, that team
is in the division `emea`, and the division is in the project `orders-eu`. Bo is in the team
`us-sales`, which has no parent. The order `ord-0003` belongs to the project `orders-eu`, and
the order `ord-0900` belongs to another project, `orders-us`.

```{figure} _static/figures/entity-hierarchy.*
:alt: An entity hierarchy. User::"alice" is in Team::"eu-support", which is in Division::"emea", which is in Project::"orders-eu"; Order::"ord-0003" is in the same project. One reviewed permit lets a principal in that project read a resource in that project, so alice may read the order. The policy mentions neither the team nor the division, and severing any one edge removes the access.
:width: 100%

Cedar follows parent edges, so one permit that names only the project lets alice read an order in it.
```

`in` walks up that hierarchy. `A in B` is true when `A` is `B` itself, or when `B` is a parent
of `A`, or a parent of a parent, at any distance. One policy can then name only the top:

```cedar
@id("project-members-may-read-project-orders")
permit (
  principal in Project::"orders-eu",
  action == Action::"order.read",
  resource in Project::"orders-eu"
);
```

| Who asks | To read | Answer | Why |
| --- | --- | --- | --- |
| `User::"alice"` | `Order::"ord-0003"` | allow | alice is three steps below the project, and the order is one step below it |
| `User::"bo"` | `Order::"ord-0003"` | deny | no path leads from bo up to the project |
| `User::"alice"` | `Order::"ord-0900"` | deny | that order is in another project |

The policy mentions neither the team nor the division. The first answer rests on four arrows:
three from alice up to the project, and one from the order. Remove any one of them and alice
is denied, with no code changed. That is how "a member of a team that works on the project"
is decided without an `if`.

A role works the same way. In the earlier sections `principal in Role::"support"` was true
for alice because `Role::"support"` is another of her parents. In sentrykit, roles, teams and
resources are loaded when the application starts, and each principal arrives with its own
parents and attributes.

## The rest of the vocabulary

These are the remaining forms you will meet in the other pages:

| You will see | Read it as |
| --- | --- |
| `principal == User::"ana"` | exactly this entity |
| `principal in Role::"admin"` | this entity, or anything below it |
| `action in [Action::"admin.grant", Action::"admin.revoke"]` | any one of the listed actions |
| `resource is Tool` | any entity of this type |
| `unless { ... }` | the policy applies only if the condition is false |
| `resource.owner == principal` | the value of an attribute, here compared with the principal |
| `context has now` | whether the context carries this value |
| `context.acr like "urn:*"` | text that fits a pattern, where `*` stands for any run of characters |
| `resource.channels.contains(context.channel)` | whether a set holds a value |
| `@constraints("...")` | an annotation: a label on the policy that Cedar stores and never acts on |
| `// a note` | a comment |

Conditions combine with `&&` (and), `||` (or) and `!` (not). A policy may carry both a `when`
and an `unless`. It then applies only if the `when` is true and the `unless` is false.

`@id` is an annotation too. sentrykit gives meaning to three more: `@constraints`,
`@obligations` and `@budget`. [Policies & patterns](policies.md) explains each.

## What Cedar does not do, and where sentrykit starts

Cedar's answer is one word, allow or deny, for one request. It has no way to say "allow, but
with a smaller `limit`", and no way to say "allow, and use this region because none was
given". sentrykit adds that layer above the answer:

- **Argument constraints.** For each principal and action, which values each argument may
  take.
- **Narrow and continue.** Alice may search with a `limit` of at most 50, and her default
  is 10. She asks for 500. The 500 is rejected, her own default fills the gap, and the call
  runs with `limit=10`. The value she may not have is replaced by her default; it is never
  trimmed down to the largest value she may have.
- **Default injection.** An argument she leaves out is filled from her defaults in the same
  way.
- **An audit record**, once an audit sink is configured. What was decided, for whom, and by
  which policies.

Two kinds of thing drive all of it, and they are kept apart:

- **Policies are code.** The rules live in `.cedar` files and change through review, like any
  other source file.
- **Grants are data.** Who holds which role, who is in which team and which argument values
  each principal may use are rows in a store, changed while the application runs.

## Reading the rest of the docs

- [Quickstart](quickstart.md) runs the two policies from this page end to end, with the
  narrowed call and what the caller is told about it.
- [Concepts](concepts.md) explains the steps every protected call goes through, and the
  argument constraints in full.
- [Policies & patterns](policies.md) covers policy files, the patterns that ship with the
  library, and how grants are stored and administered.

For the whole language, see the [Cedar documentation](https://docs.cedarpolicy.com/).
