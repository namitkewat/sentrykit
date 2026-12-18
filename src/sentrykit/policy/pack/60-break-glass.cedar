// Emergency access: an entitlement, a flag *and* a justification -- never a flag alone.
//
// The obvious draft -- a permit conditioned on `context.break_glass` only -- authorizes
// literally anyone: the flag is caller-supplied, and a
// Cedar permit needs no base entitlement to fire. So the resource declares an
// `emergency_role`, the principal must be in it, and the context must carry a non-empty
// justification.
//
// The forbid half is what makes an emergency-only resource emergency-only, and its exception
// is the *whole* of that sentence, not the flag. A forbid that stood down as soon as the flag
// was raised would hand the resource to any other permit in the policy set -- an ordinary
// role, an owner, a group -- with no emergency entitlement, no justification and no
// obligation, because the flag is the one part the caller supplies. So it fires unless the
// principal holds the emergency role *and* raised the flag *and* said why. The permit carries
// a mandatory obligation, so a call that proceeds this way cannot proceed quietly.
//
// `== true` rather than a bare `context.break_glass`: equality never fails to evaluate, so a
// flag that arrives as the wrong type leaves the forbid standing instead of skipping it.
@id("emergency-resource-forbidden-outside-break-glass")
forbid (principal, action, resource)
when
{
  resource has emergency_only &&
  resource.emergency_only == true &&
  !(
    context has break_glass &&
    context.break_glass == true &&
    resource has emergency_role &&
    principal in resource.emergency_role &&
    context has justification &&
    context.justification != ""
  )
};

@id("break-the-glass")
@obligations("notify:secops,record:justification")
permit (principal, action, resource)
when
{
  resource has emergency_only &&
  resource.emergency_only &&
  resource has emergency_role &&
  principal in resource.emergency_role &&
  context has break_glass &&
  context.break_glass &&
  context has justification &&
  context.justification != ""
};
