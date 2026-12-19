// An action offered on some channels and not on others.
//
// The resource lists the `channels` it may be reached through, and a call arriving on any
// other is refused. This is how an action stays available to a person at the web interface
// while being closed to an agent: the web adapters establish `http`, the agent adapters
// establish `agent`, the admin command line establishes `cli`, a plain in-process call is
// `internal`, and the list names the ones that may proceed.
//
// The channel is established by the adapter at the boundary, not proposed by the caller, and
// the engine fills in `internal` when nothing established one -- so a request always carries
// a channel, and a resource that lists none of the ones in use is closed to all of them. The
// forbid is still written as "unless the context shows a listed channel", so a request that
// somehow carried none would be refused rather than waved through. A forbid, so it out-votes
// every permit in the policy set, the break-the-glass permit included.
@id("channel-not-permitted-forbidden")
forbid (principal, action, resource)
when
{
  resource has channels &&
  !(context has channel && resource.channels.contains(context.channel))
};
