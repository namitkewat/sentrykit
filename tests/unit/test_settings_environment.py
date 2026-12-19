"""How ``Settings`` reads the environment, spelled out value by value.

The settings model reads ``SENTRYKIT_*`` with a reader of its own rather than through a
settings library, so these tests are the contract that reader keeps. They were written
against the previous implementation first and pass on both: a deployment configured by
environment variables must not be able to tell the difference.
"""

from __future__ import annotations

import subprocess
import sys

import pytest
from pydantic import ValidationError

from sentrykit.config import Settings, configure, get_settings, reset_settings
from sentrykit.errors import ConfigurationError


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "VERBOSITY",
        "ARG_HANDLING",
        "FAIL_MODE",
        "REDACTION",
        "ENVELOPE_ON_SUCCESS",
        "AUDIT_SINK",
        "HMAC_KEY",
        "MASK_DEFAULT",
        "AUDIT_SCOPE",
        "AUDIT_DETAIL",
        "AUDIT_UNAUTHENTICATED",
        "AUDIT_UNAUTHENTICATED_LIMIT",
        "AUDIT_COMPLETION",
    ):
        monkeypatch.delenv(f"SENTRYKIT_{name}", raising=False)
    reset_settings()


def test_every_setting_can_be_set_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_VERBOSITY", "debug")
    monkeypatch.setenv("SENTRYKIT_ARG_HANDLING", "strict")
    monkeypatch.setenv("SENTRYKIT_FAIL_MODE", "open")
    monkeypatch.setenv("SENTRYKIT_REDACTION", "false")
    monkeypatch.setenv("SENTRYKIT_ENVELOPE_ON_SUCCESS", "0")
    monkeypatch.setenv("SENTRYKIT_AUDIT_SINK", "jsonl://./audit.jsonl")
    monkeypatch.setenv("SENTRYKIT_COUNTER_STORE", "sqlite://./counters.db")
    monkeypatch.setenv("SENTRYKIT_HMAC_KEY", "k3y")
    monkeypatch.setenv("SENTRYKIT_MASK_DEFAULT", "redact")
    monkeypatch.setenv("SENTRYKIT_AUDIT_SCOPE", "exceptions")
    monkeypatch.setenv("SENTRYKIT_AUDIT_DETAIL", "compact")
    monkeypatch.setenv("SENTRYKIT_AUDIT_UNAUTHENTICATED", "true")
    monkeypatch.setenv("SENTRYKIT_AUDIT_UNAUTHENTICATED_LIMIT", "60")
    monkeypatch.setenv("SENTRYKIT_AUDIT_COMPLETION", "failures")

    settings = Settings()

    assert settings.verbosity == "debug"
    assert settings.arg_handling == "strict"
    assert settings.fail_mode == "open"
    assert settings.redaction is False
    assert settings.envelope_on_success is False
    assert settings.audit_sink == "jsonl://./audit.jsonl"
    assert settings.counter_store == "sqlite://./counters.db"
    assert settings.hmac_key is not None
    assert settings.hmac_key.get_secret_value() == "k3y"
    assert settings.mask_default == "redact"
    assert settings.audit_scope == "exceptions"
    assert settings.audit_detail == "compact"
    assert settings.audit_unauthenticated is True
    assert settings.audit_unauthenticated_limit == 60
    assert settings.audit_completion == "failures"
    # Nothing was left at its default, so no setting is missing from this test.
    assert not {
        name
        for name, value in settings.model_dump().items()
        if value == Settings.model_fields[name].default
    }


def test_a_variable_name_is_matched_whatever_its_case(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("sentrykit_verbosity", "debug")

    assert Settings().verbosity == "debug"


@pytest.mark.parametrize(
    ("spelling", "expected"),
    [
        ("1", True),
        ("true", True),
        ("TRUE", True),
        ("yes", True),
        ("on", True),
        ("t", True),
        ("y", True),
        ("0", False),
        ("false", False),
        ("FALSE", False),
        ("no", False),
        ("off", False),
        ("f", False),
        ("n", False),
    ],
)
def test_a_flag_reads_the_usual_spellings_of_true_and_false(
    monkeypatch: pytest.MonkeyPatch, spelling: str, expected: bool
) -> None:
    monkeypatch.setenv("SENTRYKIT_REDACTION", spelling)

    assert Settings().redaction is expected


@pytest.mark.parametrize("spelling", ["2", "maybe", ""])
def test_a_flag_that_is_neither_is_refused_rather_than_guessed(
    monkeypatch: pytest.MonkeyPatch, spelling: str
) -> None:
    monkeypatch.setenv("SENTRYKIT_REDACTION", spelling)

    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize("value", ["", " debug ", "DEBUG", "loud"])
def test_a_choice_is_matched_exactly(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    # No trimming and no case folding: ``SENTRYKIT_FAIL_MODE=Closed`` silently meaning
    # something is how a security setting comes to not apply.
    monkeypatch.setenv("SENTRYKIT_VERBOSITY", value)

    with pytest.raises(ValidationError):
        Settings()


def test_a_prefixed_variable_that_names_no_setting_is_ignored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRYKIT_NOT_A_SETTING", "x")

    assert Settings() == Settings()
    assert "not_a_setting" not in Settings().model_dump()


def test_an_unprefixed_variable_is_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VERBOSITY", "debug")

    assert Settings().verbosity == "summary"


def test_an_explicit_value_beats_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_VERBOSITY", "debug")

    assert Settings(verbosity="off").verbosity == "off"


def test_an_explicit_none_beats_the_environment_too(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_SINK", "jsonl://./audit.jsonl")

    assert Settings(audit_sink=None).audit_sink is None


def test_an_empty_sink_is_kept_as_it_was_written(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_SINK", "")

    assert Settings().audit_sink == ""


def test_the_key_from_the_environment_is_not_in_the_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_HMAC_KEY", "k3y-do-not-print")

    assert "k3y-do-not-print" not in repr(Settings())
    assert "k3y-do-not-print" not in str(Settings().model_dump())


def test_the_environment_is_read_when_settings_are_built_not_when_imported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert get_settings().verbosity == "summary"
    monkeypatch.setenv("SENTRYKIT_VERBOSITY", "debug")
    assert get_settings().verbosity == "summary"  # cached until reset

    reset_settings()

    assert get_settings().verbosity == "debug"


def test_a_bad_environment_value_is_reported_as_configuration_naming_the_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRYKIT_FAIL_MODE", "sideways")

    with pytest.raises(ConfigurationError, match="fail_mode"):
        configure()


def test_settings_are_frozen() -> None:
    with pytest.raises(ValidationError):
        Settings().verbosity = "debug"  # type: ignore[misc]


def test_importing_the_package_does_not_import_a_settings_library() -> None:
    # The settings model used to be the only reason the whole of pydantic-settings, with its
    # cloud-provider sources, was imported on every start. If this fails, something has
    # brought it back.
    probe = "import sys, sentrykit; print('pydantic_settings' in sys.modules)"

    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, check=True
    )

    assert result.stdout.strip() == "False"
