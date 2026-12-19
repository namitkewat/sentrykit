// Step-up authentication: a resource says how recently, and how strongly, the caller must
// have proved who they are.
//
// `max_auth_age` is a number of seconds, and `required_acr` names the one authentication
// context class the resource accepts. Both are compared with what the request context says
// about the caller's authentication: `auth_time`, in epoch seconds like every other time in
// the pack, and `acr`.
//
// Those two keys are only worth what their source is. The host establishes them from a token
// it has *verified* -- the `auth_time` and `acr` claims of an ID token, a session record it
// wrote itself -- and never copies them from a header, a query string or a body the caller
// controls. A caller who can write `auth_time` can write "just now".
//
// Each forbid reads "unless the context shows the authentication is good enough", so a
// request that carries no `auth_time`, no `acr` or no clock is refused rather than waved
// through. A time of authentication later than `now` is refused as well: it is a clock
// fault or a forgery, and neither is a fresh login.
//
// The age is subtracted only once both ends are known to lie between zero and `now`, which
// is what keeps the subtraction from overflowing. An overflow is an evaluation error, Cedar
// skips a policy that fails to evaluate, and a skipped forbid forbids nothing -- so the
// condition is arranged so that no pair of timestamps can make it fail.
@id("stale-authentication-forbidden")
forbid (principal, action, resource)
when
{
  resource has max_auth_age &&
  !(context has auth_time &&
   context has now &&
   context.auth_time >= 0 &&
   context.auth_time <= context.now &&
   context.now - context.auth_time <= resource.max_auth_age)
};

// Equality, because authentication context classes have no order Cedar could know: whether
// one class is stronger than another is the identity provider's vocabulary. A host with
// several acceptable classes maps them onto the one name the resource declares before it
// establishes `acr`.
@id("insufficient-authentication-forbidden")
forbid (principal, action, resource)
when
{
  resource has required_acr &&
  !(context has acr && context.acr == resource.required_acr)
};
