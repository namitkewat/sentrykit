"""Approval: a high-risk action is refused until the request names who said yes.

This is confirmation, not separation of duties, and the difference is a scenario here: a
person approving what their own agent is about to do is permitted. Two *people* are the
separation-of-duties pattern's business.

The approver is established by the boundary, in the request environment, after a real
confirmation step — which is also what puts it on the record. The audit record carries the
request context, so the scenario that proceeds under an approval reads the approver back out
of the record rather than taking that on trust.

One constraint is asserted rather than assumed. A resource naming an ``approver_role`` needs
the approver's role edge in the entity graph the decision is made over, and the engine
materializes only the acting principal per request. So an approver who is the principal needs
nothing further; one who is somebody else has to be in the graph; and one the graph does not
hold is in no role, and is refused.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.errors import AuthzDenied

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, Install

OPS = EntityRef("Role", "ops")
LEAD = EntityRef("Role", "lead")
COMMANDER = EntityRef("Role", "incident-commander")
SAM = EntityRef("User", "sam")
LEA = EntityRef("User", "lea")
MO = EntityRef("User", "mo")

WORLD = (
    Entity(OPS),
    Entity(LEAD),
    Entity(COMMANDER),
    Entity(EntityRef("Resource", "purge"), {"required_role": OPS, "requires_approval": True}),
    Entity(EntityRef("Resource", "report"), {"required_role": OPS}),
    Entity(EntityRef("Resource", "archive"), {"required_role": OPS, "requires_approval": False}),
    Entity(
        EntityRef("Resource", "wire"),
        {"required_role": OPS, "requires_approval": True, "approver_role": LEAD},
    ),
    Entity(EntityRef("Resource", "payroll"), {"required_role": OPS, "approver_role": LEAD}),
    Entity(
        EntityRef("Resource", "failover"),
        {"emergency_only": True, "emergency_role": COMMANDER, "requires_approval": True},
    ),
    # The approvers. They are in the graph because a decision about somebody else's call has
    # to be able to see their role edges; Sam, the principal, arrives per request.
    Entity(LEA, {}, (LEAD,)),
    Entity(MO, {}, (OPS,)),
)
"""Tools at each level of the pattern: one that needs an approval, one that needs it from a
role, one that names the role alone, two that need none, and an emergency-only one."""

OPERATOR = Principal(id="sam", roles=("ops",))


@protect(action='Action::"records.purge"', resource='Resource::"purge"')
def purge_records(batch: str = "") -> dict[str, object]:
    """Destructive, so it requires an approval."""
    return {"purged": batch}


@protect(action='Action::"report.run"', resource='Resource::"report"')
def run_report() -> dict[str, object]:
    """Declares nothing about approval."""
    return {"rows": 7}


@protect(action='Action::"records.archive"', resource='Resource::"archive"')
def archive_records() -> dict[str, object]:
    """Says outright that it requires none."""
    return {"archived": True}


@protect(action='Action::"wire.send"', resource='Resource::"wire"')
def send_wire() -> dict[str, object]:
    """Requires an approval from somebody in the lead role."""
    return {"sent": True}


@protect(action='Action::"payroll.run"', resource='Resource::"payroll"')
def run_payroll() -> dict[str, object]:
    """Names an approver role and says nothing else."""
    return {"ran": True}


@protect(action='Action::"region.failover"', resource='Resource::"failover"')
def fail_over() -> dict[str, object]:
    """Emergency-only, and still not something to do unconfirmed."""
    return {"failed_over": True}


# --- somebody said yes ---------------------------------------------------------------------


@pytest.mark.scenario
def test_an_unapproved_call_is_forbidden_despite_the_role(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(OPERATOR), pytest.raises(AuthzDenied) as refusal:
        purge_records(batch="2019")

    assert refusal.value.determining_policies == ["unapproved-action-forbidden"]
    assert log.determining() == ("unapproved-action-forbidden",)
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize("call", [run_report, archive_records], ids=["undeclared", "false"])
def test_a_resource_that_does_not_require_approval_is_untouched(
    govern: Install, log: AuditLog, call: object
) -> None:
    govern(*WORLD)

    # The same principal and the same absent approval as the refusal above.
    with establish(OPERATOR):
        call()  # type: ignore[operator]

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_person_may_approve_their_own_call(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # Confirmation, not four eyes: the approver is the principal. This is the user saying
    # yes to what their own agent proposed, which is the case the pattern exists for.
    with establish(OPERATOR, approved_by=SAM):
        result = purge_records(batch="2019")

    assert result["purged"] == "2019"
    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_who_approved_is_on_the_audit_record(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(OPERATOR, approved_by=LEA):
        purge_records(batch="2019")

    # Read back out of the record, through the sink's own query path: the request context is
    # recorded with the decision, so the approval is evidence rather than an assertion.
    (record,) = log.records
    assert record.outcome == "allowed"
    assert record.principal.id == "sam"
    assert record.environment["approved_by"] == ["User", "lea"]


@pytest.mark.scenario
@pytest.mark.parametrize("flag", ["true", "yes", 1], ids=repr)
def test_a_flag_of_the_wrong_type_still_requires_approval(
    govern: Install, log: AuditLog, flag: object
) -> None:
    govern(
        *WORLD,
        Entity(
            EntityRef("Resource", "mistyped"), {"required_role": OPS, "requires_approval": flag}
        ),
    )

    @protect(action='Action::"records.purge"', resource='Resource::"mistyped"')
    def purge_mistyped() -> dict[str, object]:
        return {"purged": True}

    # Anything other than the boolean `false` leaves the requirement standing.
    with establish(OPERATOR), pytest.raises(AuthzDenied) as refusal:
        purge_mistyped()

    assert refusal.value.determining_policies == ["unapproved-action-forbidden"]
    assert log.outcomes == [("decision", "denied")]


# --- the right somebody --------------------------------------------------------------------


@pytest.mark.scenario
def test_an_approver_in_the_named_role_is_permitted(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(OPERATOR, approved_by=LEA):
        send_wire()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_an_approver_outside_the_named_role_is_forbidden(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # Mo is a real colleague, in the graph, in the ops role. An approval was given -- so the
    # first forbid stands aside -- but not by somebody who may give it.
    with establish(OPERATOR, approved_by=MO), pytest.raises(AuthzDenied) as refusal:
        send_wire()

    assert refusal.value.determining_policies == ["approver-lacks-role-forbidden"]
    assert log.determining() == ("approver-lacks-role-forbidden",)
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_self_approval_does_not_satisfy_a_role_the_principal_lacks(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    with establish(OPERATOR, approved_by=SAM), pytest.raises(AuthzDenied) as refusal:
        send_wire()

    assert refusal.value.determining_policies == ["approver-lacks-role-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_self_approval_satisfies_a_role_the_principal_holds(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # The principal's own edges arrive with the request, so nothing about them has to be in
    # the stable graph for the role test to see them.
    with establish(Principal(id="sam", roles=("ops", "lead")), approved_by=SAM):
        send_wire()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_an_approver_the_graph_does_not_hold_is_forbidden(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # Nobody ever told this governor about `zed`. An entity Cedar was not given has no
    # ancestors, so it is in no role: the decision is a refusal, not an error.
    with (
        establish(OPERATOR, approved_by=EntityRef("User", "zed")),
        pytest.raises(AuthzDenied) as refusal,
    ):
        send_wire()

    assert refusal.value.determining_policies == ["approver-lacks-role-forbidden"]
    assert log.records[0].engine_errors == ()
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_naming_an_approver_role_is_itself_a_requirement_for_approval(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # `payroll` declares `approver_role` and no `requires_approval` at all.
    with establish(OPERATOR), pytest.raises(AuthzDenied) as refusal:
        run_payroll()

    assert refusal.value.determining_policies == ["approver-lacks-role-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_an_unapproved_call_to_a_role_approved_resource_names_both_policies(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    with establish(OPERATOR), pytest.raises(AuthzDenied):
        send_wire()

    # Cedar reports the determining set unordered, so this is sorted rather than positional.
    assert sorted(log.determining()) == [
        "approver-lacks-role-forbidden",
        "unapproved-action-forbidden",
    ]
    assert log.outcomes == [("decision", "denied")]


# --- composed with break-the-glass ---------------------------------------------------------


@pytest.mark.scenario
def test_break_the_glass_does_not_waive_an_approval(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # The emergency role, the flag and the justification are all present, so the
    # break-the-glass permit fires. Nobody confirmed the action, and the forbid out-votes it.
    with (
        establish(
            Principal(id="ivy", roles=("incident-commander",)),
            break_glass=True,
            justification="SEV-1 #4412",
        ),
        pytest.raises(AuthzDenied) as refusal,
    ):
        fail_over()

    assert refusal.value.determining_policies == ["unapproved-action-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_an_approved_break_glass_call_proceeds_with_its_obligations(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    with establish(
        Principal(id="ivy", roles=("incident-commander",)),
        break_glass=True,
        justification="SEV-1 #4412",
        approved_by=EntityRef("User", "ivy"),
    ):
        fail_over()

    assert log.determining() == ("break-the-glass",)
    assert log.obligations() == ("notify:secops", "record:justification")
    assert log.records[0].environment["approved_by"] == ["User", "ivy"]
    assert log.outcomes == [("decision", "allowed")]
