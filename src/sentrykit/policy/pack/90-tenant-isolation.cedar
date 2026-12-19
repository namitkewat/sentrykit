// A tenant boundary: a resource that belongs to a tenant is closed to everyone outside it.
//
// The resource declares its `tenant`, the grant store supplies the principal's, and the two
// must be the same entity. Equality, not `in`: a tenant is a boundary rather than a
// hierarchy, so belonging to something that contains the tenant is not belonging to it.
//
// Written as "refused unless the principal shows the same tenant", not as "refused when the
// two tenants differ". The two part company for a principal that carries no tenant at all --
// a service account nobody assigned one, a directory record with the field missing -- and
// that principal is refused rather than treated as belonging everywhere.
//
// A forbid, so it out-votes every permit in the policy set, the break-the-glass permit
// included: an emergency entitlement held in one tenant opens nothing in another. A resource
// that declares no tenant is shared, and this policy says nothing about it.
@id("tenant-mismatch-forbidden")
forbid (principal, action, resource)
when
{
  resource has tenant &&
  !(principal has tenant && principal.tenant == resource.tenant)
};
