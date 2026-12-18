// An entitlement that stops on its own, at both ends.
//
// A grant store already drops expired grants when it materializes a principal, so this is
// the belt to that store's braces: a principal assembled by a host's own directory, or one
// carrying an entitlement window as a plain attribute, still stops being entitled at the
// declared moment. Expressed as a forbid so it beats every permit in the pack -- an expiry
// that could be out-voted is not an expiry.
//
// Each forbid is written as "unless the clock shows the window is open", not as "if the clock
// shows it is closed". The two differ when there is no clock: a request carrying no `now`
// cannot show that a window is open, so a principal with an expiry is refused rather than
// waved through for the lack of a timestamp.
@id("entitlement-expired-forbidden")
forbid (principal, action, resource)
when
{
  principal has entitlement_expires &&
  !(context has now && context.now <= principal.entitlement_expires)
};

@id("entitlement-not-yet-valid-forbidden")
forbid (principal, action, resource)
when
{
  principal has entitlement_starts &&
  !(context has now && context.now >= principal.entitlement_starts)
};
