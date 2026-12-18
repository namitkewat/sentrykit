"""Ways a policy directory, a template link or a ceiling could say one thing and do another.

Each case here loaded cleanly and enforced something other than what the file said: a
linked id that ended its own string literal, a directory whose files concatenated in a
different order on another operating system, an annotation one letter away from the one
sentrykit reads, a bound written twice.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentrykit.cedar import CedarRequest, Entity, EntityRef, PolicyEngine
from sentrykit.constraints import ArgumentConstraint, parse_ceiling
from sentrykit.engine import merge_environment
from sentrykit.errors import ConfigurationError
from sentrykit.policy.loader import LinkedPolicySource, link_template, pack_template
from sentrykit.stores.base import PolicyBundle
from sentrykit.stores.filesystem import FilesystemPolicySource

TEMPLATE = pack_template("time-boxed-grant")
ACCESS = EntityRef("Action", "access")


def _decide(policies: str, principal: str, resource: str) -> bool:
    engine = PolicyEngine(policies)
    request = CedarRequest(
        principal=EntityRef("User", principal),
        action=ACCESS,
        resource=EntityRef("Resource", resource),
        context={"now": datetime(2026, 1, 1, tzinfo=UTC)},
    )
    return engine.evaluate(request).allowed


# --- linking a template ------------------------------------------------------------------

INJECTED_RESOURCE = 'x"); permit(principal, action, resource == Resource::"secrets'
INJECTED_ID = 'x")\npermit(principal, action, resource);\n@id("y'


def test_an_id_holding_cedar_syntax_is_linked_as_the_id_it_is() -> None:
    link = link_template(
        TEMPLATE,
        link_id="ana-x",
        principal="ana",
        resource=EntityRef("Resource", INJECTED_RESOURCE),
    )

    assert len(PolicyBundle.from_text(link.policy).provenance) == 1
    assert not _decide(link.policy, "bob", "secrets")
    assert not _decide(link.policy, "ana", "secrets")
    assert _decide(link.policy, "ana", INJECTED_RESOURCE)


def test_a_link_id_holding_cedar_syntax_cannot_add_a_policy() -> None:
    link = link_template(TEMPLATE, link_id=INJECTED_ID, principal="ana", resource="paging")

    (entry,) = PolicyBundle.from_text(link.policy).provenance
    assert entry.policy_id == INJECTED_ID
    assert not _decide(link.policy, "bob", "anything")


@pytest.mark.parametrize("resource", ['6" rack', "C:\\share\\x", "tab\there", "line\nbreak"])
def test_an_awkward_but_honest_id_links_and_matches_only_itself(resource: str) -> None:
    link = link_template(
        TEMPLATE, link_id="ana-r", principal="ana", resource=EntityRef("Resource", resource)
    )

    assert _decide(link.policy, "ana", resource)
    assert not _decide(link.policy, "ana", "something-else")


def test_an_entity_type_that_is_not_a_cedar_name_cannot_be_linked() -> None:
    with pytest.raises(ConfigurationError, match="not a Cedar name"):
        link_template(TEMPLATE, link_id="l", principal="ana", resource=EntityRef("Bad Type", "x"))


def test_a_template_holding_two_policies_is_refused_rather_than_half_expired() -> None:
    two = TEMPLATE + "\npermit (principal == ?principal, action, resource);\n"

    with pytest.raises(ConfigurationError, match="exactly one"):
        link_template(
            two,
            link_id="l",
            principal="ana",
            resource="paging",
            expires_at=datetime(2020, 1, 1, tzinfo=UTC),
        )


def test_a_linked_expiry_still_expires() -> None:
    lapsed = link_template(
        TEMPLATE,
        link_id="l",
        principal="ana",
        resource="paging",
        expires_at=datetime(2020, 1, 1, tzinfo=UTC),
    )
    bundle = LinkedPolicySource([lapsed]).load()

    assert not _decide(bundle.policies, "ana", "paging")


# --- a directory of policy files ----------------------------------------------------------


def test_files_are_concatenated_in_one_order_on_every_platform(tmp_path: Path) -> None:
    # Mixed case and an underscore: the names a case-insensitive sort and a codepoint sort
    # disagree about.
    for name in ("a-permit", "B-forbid", "Z", "_x"):
        (tmp_path / f"{name}.cedar").write_text(
            f'@id("{name}") permit (principal, action, resource);\n', encoding="utf-8"
        )

    bundle = FilesystemPolicySource(tmp_path).load()

    assert [entry.policy_id for entry in bundle.provenance] == ["B-forbid", "Z", "_x", "a-permit"]


def _directory(tmp_path: Path, entities: object) -> FilesystemPolicySource:
    (tmp_path / "p.cedar").write_text(
        '@id("rbac") permit (principal, action, resource) '
        "when { resource has required_role && principal in resource.required_role };\n",
        encoding="utf-8",
    )
    (tmp_path / "entities.json").write_text(json.dumps(entities), encoding="utf-8")
    return FilesystemPolicySource(tmp_path)


def test_an_entity_file_can_say_which_role_a_resource_requires(tmp_path: Path) -> None:
    source = _directory(
        tmp_path,
        [
            {"uid": {"type": "Role", "id": "support"}},
            {
                "uid": {"type": "Resource", "id": "desk"},
                "attrs": {"required_role": {"__entity": {"type": "Role", "id": "support"}}},
            },
        ],
    )

    engine = source.load().engine()
    member = Entity(EntityRef("User", "sam"), parents=(EntityRef("Role", "support"),))
    request = CedarRequest(
        principal=member.uid,
        action=ACCESS,
        resource=EntityRef("Resource", "desk"),
        entities=(member,),
    )

    decision = engine.evaluate(request)

    assert decision.errors == ()
    assert decision.allowed


@pytest.mark.parametrize("typo", ["parent", "attr", "Parents", "uid "])
def test_a_misspelled_key_in_an_entity_file_is_refused_at_load(tmp_path: Path, typo: str) -> None:
    source = _directory(tmp_path, [{"uid": {"type": "Role", "id": "r"}, typo: []}])

    with pytest.raises(ConfigurationError, match="unknown key"):
        source.load()


def test_an_extension_value_in_an_entity_file_is_refused_at_load(tmp_path: Path) -> None:
    source = _directory(
        tmp_path,
        [
            {
                "uid": {"type": "Resource", "id": "r"},
                "attrs": {"ip": {"__extn": {"fn": "ip", "arg": "1.2.3.4"}}},
            }
        ],
    )

    with pytest.raises(ConfigurationError, match="__extn"):
        source.load()


# --- annotations --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "annotation", ["constraint", "Constraints", "CONSTRAINTS", "obligation", "Obligations"]
)
def test_an_annotation_one_slip_from_one_sentrykit_reads_is_refused(annotation: str) -> None:
    text = f'@id("p") @{annotation}("x") permit (principal, action, resource);'

    with pytest.raises(ConfigurationError, match="did you mean"):
        PolicyBundle.from_text(text)


def test_an_unrelated_annotation_is_still_carried_through() -> None:
    bundle = PolicyBundle.from_text('@id("p") @risk("high") permit (principal, action, resource);')

    assert bundle.provenance[0].annotations["risk"] == "high"


# --- a ceiling ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "declaration",
    ['{"limit": {"maximum": 1, "maximum": 999999999}}', '{"limit": {"maximum": 1}, "limit": {}}'],
)
def test_a_ceiling_that_names_something_twice_is_refused(declaration: str) -> None:
    with pytest.raises(ConfigurationError, match="more than once"):
        parse_ceiling(declaration, policy="p")


@pytest.mark.parametrize("bound", ["minimum", "maximum"])
def test_a_bound_that_is_not_a_number_bounds_everything_and_is_refused_at_the_write(
    bound: str,
) -> None:
    constraint = ArgumentConstraint(**{bound: float("nan")})  # type: ignore[arg-type]

    assert constraint.check("n", 5) is not None
    assert constraint.check("n", -(10**9)) is not None
    assert any("not a number" in problem for problem in constraint.inconsistencies())


# --- the clock ----------------------------------------------------------------------------


def test_a_clock_passed_as_none_is_replaced_rather_than_dropped() -> None:
    environment = merge_environment({}, {"now": None})

    assert isinstance(environment["now"], datetime)


def test_a_clock_the_host_supplied_is_kept() -> None:
    fixed = datetime(2026, 1, 1, tzinfo=UTC) - timedelta(days=3)

    assert merge_environment({"now": fixed}, None)["now"] is fixed
