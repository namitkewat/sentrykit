// A suspended account stops, and so does everything acting for it.
//
// Suspension is one attribute on the principal, so applying it is a store write and lifting
// it is a revocation: no role has to be unpicked and put back afterwards. As a forbid it
// out-votes every permit in the policy set, the break-the-glass permit included.
//
// "Unless `suspended` is exactly `false`", not "if `suspended` is `true`". An attribute
// written through a text interface arrives as the string "true", which is not the boolean,
// and a rule that tested for `true` would wave that account through. So any value other than
// the boolean `false` suspends -- which also means a suspension is lifted by withdrawing the
// attribute, never by setting it to the string "false".
@id("suspended-principal-forbidden")
forbid (principal, action, resource)
when { principal has suspended && !(principal.suspended == false) };

// A suspended account must not keep acting through its agents, so the delegator is asked
// too -- both the one the request names in `on_behalf_of` and the one the principal records
// in `delegated_by`. The second is what keeps this true when the delegation pattern is not
// loaded beside it to make a delegate declare who it acts for.
//
// A delegator can only be asked if it is in the entity graph the decision is made over.
// Cedar answers `has` with false for an entity it was not given, exactly as it does for one
// that carries no such attribute, so a delegator the graph does not hold is not refused
// here: it cannot be told apart from a delegator who is simply not suspended, and refusing
// both would refuse every delegated call in a deployment that never adopted this pattern.
// A host that wants a suspension to reach an account's agents puts that account, with its
// `suspended` attribute, in the graph.
@id("suspended-delegator-forbidden")
forbid (principal, action, resource)
when
{
  (context has on_behalf_of &&
   context.on_behalf_of has suspended &&
   !(context.on_behalf_of.suspended == false)) ||
  (principal has delegated_by &&
   principal.delegated_by has suspended &&
   !(principal.delegated_by.suspended == false))
};
