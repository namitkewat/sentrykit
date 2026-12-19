"""The pack's starters: valid Cedar to copy and edit, and never policy the pack decides with.

A starter exists because two things cannot ship as policy — a permit for the admin actions
names the host's admin role, and an argument ceiling names the arguments of the host's
callables. So each starter is tested for two properties that pull in opposite directions:

* **It is real.** It parses exactly as shipped, it is formatted the way Cedar would write it,
  and ``sentrykit policy validate`` passes on a directory holding a copy — because a file that
  has to be fixed before it can be edited is not a starting point.
* **It is inert.** No policy source ever loads one, and the names a host must replace match no
  principal and no request, so a copy nobody edited permits nothing.

The command that hands one out is tested here too, down to the part that matters most: it
does not overwrite a file that is already there, because the likeliest thing at that path is
the copy somebody has already edited.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sentrykit.cedar import CedarRequest, Entity, EntityRef, format_policies, policy_annotations
from sentrykit.cli import ADMIN_RESOURCE, EXIT_FAILED, EXIT_OK, GRANT_ACTION, main
from sentrykit.errors import ConfigurationError
from sentrykit.policy import (
    PATTERNS,
    STARTER_SUFFIX,
    STARTERS,
    PackPolicySource,
    PackStarter,
    load_pack,
    pack_root,
    pack_starter,
)
from sentrykit.registry import build_policy_source
from sentrykit.stores.base import PolicyBundle

STARTER_DIR = pack_root() / "starters"
"""Where the starters ship, beside the pack and outside every glob that loads policy."""

EVERY_STARTER = list(STARTERS.values())


# --- the table and the directory agree ---------------------------------------------------


@pytest.mark.unit
def test_every_starter_file_that_ships_is_named_by_the_table() -> None:
    shipped = {path.name for path in STARTER_DIR.iterdir() if path.is_file()}

    assert shipped == {starter.file for starter in EVERY_STARTER}


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_a_starters_name_is_its_key_and_its_file_carries_the_suffix(starter: PackStarter) -> None:
    assert STARTERS[starter.name] is starter
    assert starter.file == f"{starter.name}{STARTER_SUFFIX}"


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_a_starters_declared_policy_ids_match_its_file_in_order(starter: PackStarter) -> None:
    declared = tuple(annotation.declared_id for annotation in policy_annotations(starter.text))

    assert declared == starter.policy_ids


@pytest.mark.unit
def test_a_starter_is_read_by_name_with_or_without_its_suffix() -> None:
    assert pack_starter("admin-actions") == pack_starter(f"admin-actions{STARTER_SUFFIX}")
    assert pack_starter("admin-actions") == STARTERS["admin-actions"].text


@pytest.mark.unit
def test_an_unknown_starter_is_refused_and_the_real_ones_are_named() -> None:
    with pytest.raises(ConfigurationError) as refusal:
        pack_starter("rbac")

    assert "admin-actions" in str(refusal.value)
    assert "argument-ceilings" in str(refusal.value)


# --- a starter is real -------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_a_starter_loads_exactly_as_shipped(starter: PackStarter) -> None:
    bundle = PolicyBundle.from_text(starter.text)

    assert len(bundle.provenance) == len(starter.policy_ids)


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_a_starter_is_formatted_as_cedar_would_write_it(starter: PackStarter) -> None:
    assert format_policies(starter.text).strip() == starter.text.strip()


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_a_starter_is_ascii_so_it_prints_on_any_console(starter: PackStarter) -> None:
    assert starter.text.isascii()


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_policy_validate_passes_on_a_directory_holding_a_copy(
    starter: PackStarter, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / f"10-{starter.name}.cedar").write_text(starter.text, encoding="utf-8")

    code = main(["policy", "validate", str(tmp_path)])

    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "error" not in out
    assert "warning" not in out


@pytest.mark.unit
def test_the_ceilings_starter_declares_ceilings_a_bundle_can_load() -> None:
    # Cedar type-checks annotation values not at all, so "it parses" says nothing about the
    # ceilings. Building the bundle is what reads them, and a malformed one raises here.
    assert PolicyBundle.from_text(pack_starter("argument-ceilings")).declares_ceilings


# --- a starter is inert ------------------------------------------------------------------


@pytest.mark.unit
def test_no_starter_sits_where_a_policy_glob_would_find_it() -> None:
    assert list(STARTER_DIR.glob("*.cedar")) == []
    assert not STARTER_SUFFIX.endswith(".cedar")
    assert sorted(path.name for path in pack_root().glob("*.cedar")) == sorted(
        pattern.file for pattern in PATTERNS.values()
    )


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_the_loaded_pack_holds_nothing_from_a_starter(starter: PackStarter) -> None:
    bundle = load_pack()
    loaded = {entry.policy_id for entry in bundle.provenance}

    assert loaded.isdisjoint(starter.policy_ids)
    assert "REPLACE_ME" not in bundle.policies
    assert not bundle.declares_ceilings


@pytest.mark.unit
def test_the_pack_dsn_loads_the_patterns_and_no_starter() -> None:
    source = build_policy_source("pack://")

    assert isinstance(source, PackPolicySource)
    assert {pattern.name for pattern in source.patterns} == set(PATTERNS)
    assert "REPLACE_ME" not in source.load().policies


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_a_starter_cannot_be_selected_as_a_pattern(starter: PackStarter) -> None:
    with pytest.raises(ConfigurationError):
        load_pack(patterns=[starter.name])


@pytest.mark.unit
def test_validating_the_shipped_pack_reads_the_patterns_and_no_starter(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["policy", "validate", "--json"])

    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert STARTER_SUFFIX not in out
    assert all(f'"{pattern.file}"' in out for pattern in PATTERNS.values())


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_every_name_a_host_must_replace_is_an_obvious_placeholder(starter: PackStarter) -> None:
    assert starter.placeholders
    assert all(name.startswith("REPLACE_ME_") for name in starter.placeholders)
    # Nothing else in the head of a permit names a role, so a copy with every placeholder
    # replaced names only what the host chose.
    permits_naming_a_role = [
        line for line in starter.text.splitlines() if line.strip().startswith("principal in Role::")
    ]
    assert permits_naming_a_role
    assert all("REPLACE_ME_" in line for line in permits_naming_a_role)


@pytest.mark.unit
def test_an_unedited_admin_starter_permits_nobody() -> None:
    engine = PolicyBundle.from_text(pack_starter("admin-actions")).engine()
    admin = EntityRef("User", "root")

    # An operator holding a role called `admin`, with a reason, on the command line: every
    # condition a real deployment would meet. The starter still names a role nobody is in.
    decision = engine.with_entities([Entity(admin, {}, (EntityRef("Role", "admin"),))]).evaluate(
        CedarRequest(
            principal=admin,
            action=EntityRef.parse(GRANT_ACTION),
            resource=EntityRef.parse(ADMIN_RESOURCE),
            context={
                "channel": "cli",
                "args": {"principal": 'User::"ana"', "kind": "role", "subject": "oncall"},
            },
        )
    )

    assert not decision.allowed


# --- sentrykit policy starter ------------------------------------------------------------


@pytest.mark.unit
def test_with_no_name_the_command_lists_every_starter_and_its_summary(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["policy", "starter"])

    out = capsys.readouterr().out
    assert code == EXIT_OK
    lines = out.splitlines()
    assert [line.split()[0] for line in lines] == list(STARTERS)
    assert all(starter.summary in line for starter, line in zip(EVERY_STARTER, lines, strict=True))
    assert out.isascii()


@pytest.mark.unit
@pytest.mark.parametrize("starter", EVERY_STARTER, ids=lambda s: s.name)
def test_with_a_name_the_command_prints_exactly_the_starters_text(
    starter: PackStarter, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["policy", "starter", starter.name])

    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert captured.out == starter.text
    assert captured.err == ""


@pytest.mark.unit
def test_out_writes_the_starter_and_says_what_to_do_next(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "policies" / "00-admin.cedar"

    code = main(["policy", "starter", "admin-actions", "--out", str(destination)])

    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert destination.read_text(encoding="utf-8") == pack_starter("admin-actions")
    # The same bytes on every platform: no carriage return, whatever wrote the file.
    assert b"\r" not in destination.read_bytes()
    assert str(destination) in out
    assert "REPLACE_ME" in out


@pytest.mark.unit
def test_out_naming_a_directory_writes_a_cedar_file_named_after_the_starter(
    tmp_path: Path,
) -> None:
    code = main(["policy", "starter", "argument-ceilings", "--out", str(tmp_path)])

    assert code == EXIT_OK
    written = tmp_path / "argument-ceilings.cedar"
    assert written.read_text(encoding="utf-8") == pack_starter("argument-ceilings")


@pytest.mark.unit
def test_a_written_copy_validates_where_it_landed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["policy", "starter", "admin-actions", "--out", str(tmp_path)]) == EXIT_OK
    capsys.readouterr()

    code = main(["policy", "validate", str(tmp_path)])

    assert code == EXIT_OK
    assert "warning" not in capsys.readouterr().out


@pytest.mark.unit
def test_an_existing_file_is_never_overwritten_without_force(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "00-admin.cedar"
    edited = '@id("mine")\npermit (principal in Role::"platform", action, resource);\n'
    destination.write_text(edited, encoding="utf-8")

    code = main(["policy", "starter", "admin-actions", "--out", str(destination)])

    captured = capsys.readouterr()
    assert code == EXIT_FAILED
    assert destination.read_text(encoding="utf-8") == edited
    assert "--force" in captured.err
    assert captured.out == ""


@pytest.mark.unit
def test_an_existing_file_in_a_named_directory_is_protected_too(tmp_path: Path) -> None:
    existing = tmp_path / "admin-actions.cedar"
    existing.write_text("// mine\n", encoding="utf-8")

    code = main(["policy", "starter", "admin-actions", "--out", str(tmp_path)])

    assert code == EXIT_FAILED
    assert existing.read_text(encoding="utf-8") == "// mine\n"


@pytest.mark.unit
def test_force_overwrites_an_existing_file(tmp_path: Path) -> None:
    destination = tmp_path / "00-admin.cedar"
    destination.write_text("// stale\n", encoding="utf-8")

    code = main(["policy", "starter", "admin-actions", "--out", str(destination), "--force"])

    assert code == EXIT_OK
    assert destination.read_text(encoding="utf-8") == pack_starter("admin-actions")


@pytest.mark.unit
def test_an_unknown_starter_fails_the_command_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "nope.cedar"

    code = main(["policy", "starter", "nope", "--out", str(destination)])

    assert code == EXIT_FAILED
    assert not destination.exists()
    assert "admin-actions" in capsys.readouterr().err


@pytest.mark.unit
@pytest.mark.parametrize("flags", [["--out", "x.cedar"], ["--force"]], ids=["out", "force"])
def test_out_and_force_without_a_name_are_refused(
    flags: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    code = main(["policy", "starter", *flags])

    captured = capsys.readouterr()
    assert code == EXIT_FAILED
    assert captured.out == ""
    assert list(tmp_path.iterdir()) == []
