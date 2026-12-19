// Human approval before a high-risk action: the call is refused until somebody has said yes.
//
// A resource -- a destructive agent tool, typically -- declares `requires_approval`, and the
// call is refused unless the request context names who approved it in `approved_by`. This is
// confirmation, not separation of duties: the approver may be the principal themself, a
// person confirming what their own agent is about to do. Two people are the
// separation-of-duties pattern's business, and the two compose.
//
// `approved_by` is established by the host, after a real confirmation step -- for an MCP
// server, an elicitation the user answered -- and never copied from the arguments of the
// call being approved, which are the very thing awaiting approval. It travels in the request
// context, and the audit record carries the request context, so who approved a call is on
// the record beside the call.
//
// "Unless `requires_approval` is exactly `false`", for the reason a suspension is written
// that way: a flag that arrives as the wrong type leaves the requirement standing. Both
// forbids out-vote every permit in the policy set, the break-the-glass permit included.
@id("unapproved-action-forbidden")
forbid (principal, action, resource)
when
{
  resource has requires_approval &&
  !(resource.requires_approval == false) &&
  !(context has approved_by)
};

// A resource may also say *who* can approve, by naming a role. Declaring `approver_role` is
// itself a requirement for approval, whatever `requires_approval` says.
//
// The approver's role edge has to be in the entity graph the decision is made over: an
// approver the graph does not hold is in no role, and the call is refused. When the approver
// is the principal, the edge is already there. `in` also holds for the role itself, which is
// one more reason `approved_by` has to be the approver's own identity as the host
// established it rather than anything a caller can choose.
@id("approver-lacks-role-forbidden")
forbid (principal, action, resource)
when
{
  resource has approver_role &&
  !(context has approved_by && context.approved_by in resource.approver_role)
};
