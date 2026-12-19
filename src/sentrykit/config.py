"""Runtime settings for sentrykit.

Settings are read from the environment with the ``SENTRYKIT_`` prefix (or set explicitly by
the host application through :func:`configure`) and resolved per protected action, so a
single noisy or strict action can deviate from the process-wide default without a second
configuration mechanism.

The knobs and their meaning:

``verbosity``
    How much of the ``_authz`` envelope is rendered — ``off`` emits none at all, ``summary``
    names what happened, ``verbose`` adds the argument values, ``debug`` adds the decision
    trace.
``arg_handling``
    ``lenient`` silently drops arguments the policy rejects; ``strict`` raises
    :class:`~sentrykit.errors.ArgumentRejected` on the first violation.
``fail_mode``
    What to do when the *engine* fails beside a call Cedar otherwise allowed — a policy that
    will not evaluate, an unavailable audit sink. ``closed`` refuses the call; ``open``
    proceeds and records the failure. Neither mode lets a call through that no policy
    permitted: a *denial* denies under both, as does a missing principal, and so does an
    evaluation that failed without any permit matching cleanly. ``open`` tolerates an error
    beside a permit, never one in place of a permit.
``redaction``
    Whether sensitive argument values are masked before they leave the engine. The flag is
    carried through the envelope; the strategies themselves live in
    :mod:`sentrykit.masking`.
``envelope_on_success``
    Whether a successful invocation gets an envelope attached at all. Denials always carry
    their detail on the raised error, regardless.
``audit_sink``
    DSN of the sink decisions are written to — ``jsonl://./audit.jsonl``. Unset means no
    audit trail is emitted at all, which is the right default for a library that must not
    start writing files because it was imported.
``counter_store``
    DSN of the store declared budgets are counted in — ``sqlite://./var/counters.db``.
    Unset means none is wired, and a policy set that declares a budget then refuses to load:
    a counter is never assumed, because one kept in each worker process would allow the
    budget once per worker.
``hmac_key``
    Key for the ``hmac`` masking strategy. Held as a ``SecretStr`` so it cannot be printed
    into a debug trace or a repr by accident.
``mask_default``
    Which strategy an unqualified ``mask:`` obligation or a bare ``Sensitive()`` marker
    resolves to. ``hmac`` by default, because it is the only strategy that keeps records
    correlatable without keeping the value.
``audit_scope``
    Which decisions the audit trail writes. ``all``, the default, writes every one.
    ``exceptions`` leaves out a decision only when the call was allowed, no argument was
    rejected, the engine reported no error and the determining policies attached no
    obligation — every refusal, every narrowed call and every call somebody attached an
    obligation to is still written. ``none`` writes no decision record for the action at all,
    refusals included: it is the host's explicit choice not to audit that action. A decision
    left out is counted, and the count is carried on the next record the trail writes. Admin
    mutations are written whatever this says.
``audit_detail``
    How much a written decision record carries. ``full``, the default, snapshots the
    principal and keeps the proposal and the per-policy provenance. ``compact`` keeps the
    principal's uid alone and drops the proposal and the provenance; the record says that it
    is compact, and it cannot be replayed from its own snapshot.
``audit_unauthenticated``
    Whether a call refused for having no principal writes a record. Off by default, because
    such a call can be made by anybody, as often as they like, and the log is append-only.
``audit_unauthenticated_limit``
    The most such records one audit trail writes for one action in any sixty seconds. Unset,
    the default, means no limit. A record over the limit is not written; it is counted, and
    the count is carried on the next record the trail writes. Each process counts its own, so
    several worker processes allow that many times the limit between them. Zero and negative
    numbers are refused: writing none is what turning ``audit_unauthenticated`` off is for.
``audit_completion``
    Whether a second record says how an allowed call ended. ``off``, the default, writes
    none: the trail then says a call was allowed and not whether it ran to the end.
    ``failures`` writes one when the callable raised, and ``all`` writes one when it returned
    as well. The record names the exception's type and how long the callable ran, and never
    its message, its arguments or its result. It answers to this setting alone, whatever
    ``audit_scope`` and ``audit_detail`` say about the decision it completes.

Note that ``verbosity`` and the ``audit_*`` settings are unrelated: the first decides what a
*caller* is shown in the envelope, the others what the *record* holds.

Note that ``redaction`` governs the caller-facing envelope and the operational logs only. It
does **not** reach the audit path: masking before an immutable write is not configurable,
because that write is the one that cannot be taken back.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable, Mapping
from typing import Final, Literal, TypedDict, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from typing_extensions import Unpack

from sentrykit.errors import ConfigurationError

__all__ = [
    "ENV_PREFIX",
    "ArgHandling",
    "AuditCompletion",
    "AuditDetail",
    "AuditScope",
    "FailMode",
    "MaskDefault",
    "Settings",
    "SettingsOverrides",
    "Verbosity",
    "apply_overrides",
    "clear_action_overrides",
    "configure",
    "get_settings",
    "override_action",
    "reset_settings",
    "settings_for",
]

_logger: Final = logging.getLogger("sentrykit.config")

Verbosity = Literal["off", "summary", "verbose", "debug"]
"""How much of the ``_authz`` envelope to render."""

ArgHandling = Literal["lenient", "strict"]
"""Whether a policy-rejected argument is dropped (``lenient``) or fatal (``strict``)."""

FailMode = Literal["closed", "open"]
"""Whether an engine failure refuses the call (``closed``) or lets it through (``open``)."""

MaskDefault = Literal["redact", "partial", "hmac", "tokenize"]
"""Default masking strategy.

Spelled out here rather than imported from :mod:`sentrykit.masking` so that configuration
stays at the bottom of the dependency graph — masking imports config, not the other way
round. The two are kept in step by a unit test.
"""

AuditScope = Literal["all", "exceptions", "none"]
"""Which decisions are written to the audit trail: every one, the ones that were not a clean
allow, or none of them."""

AuditDetail = Literal["full", "compact"]
"""How much a written decision record carries: the whole snapshot, or the principal's uid
with no proposal and no provenance."""

AuditCompletion = Literal["off", "failures", "all"]
"""Whether an allowed call gets a second record saying how it ended: never, only when the
callable raised, or whenever it ran."""

ENV_PREFIX: Final = "SENTRYKIT_"
"""Environment-variable prefix, e.g. ``SENTRYKIT_VERBOSITY=debug``."""

_ACTION_UID_RE: Final = re.compile(
    r'^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*::"(?P<id>.*)"$'
)
"""Matches a Cedar uid so an override key can be reduced to its bare action id.

Deliberately local: config resolves the two spellings of an action name and nothing more, so
it has no reason to know about :mod:`sentrykit.cedar`.
"""


class SettingsOverrides(TypedDict, total=False):
    """Keyword overrides accepted by :func:`configure` and :func:`override_action`.

    Declared as a ``TypedDict`` so the variadic keyword arguments of those two functions stay
    fully typed instead of collapsing to ``Any``.
    """

    verbosity: Verbosity
    arg_handling: ArgHandling
    fail_mode: FailMode
    redaction: bool
    envelope_on_success: bool
    audit_sink: str | None
    counter_store: str | None
    hmac_key: SecretStr | None
    mask_default: MaskDefault
    audit_scope: AuditScope
    audit_detail: AuditDetail
    audit_unauthenticated: bool
    audit_unauthenticated_limit: int | None
    audit_completion: AuditCompletion


def _from_environment(names: Iterable[str]) -> dict[str, str]:
    """Read the settings the environment spells, as the text it spells them in.

    A variable is matched to a setting by its name with the prefix removed, whatever the case
    of either. Its value is returned untouched — no trimming, no case folding — and is
    validated like any other value, so ``SENTRYKIT_FAIL_MODE=Closed`` is an error and not a
    setting that silently means something else.

    Args:
        names: The names of the settings that exist.

    Returns:
        The settings found in the environment, keyed by setting name.
    """
    prefix = ENV_PREFIX.lower()
    wanted = {f"{prefix}{name}": name for name in names}
    found: dict[str, str] = {}
    for variable, value in os.environ.items():
        name = wanted.get(variable.lower())
        if name is not None:
            found[name] = value
    return found


class Settings(BaseModel):
    """Process-wide sentrykit configuration.

    Building one reads the environment: each setting takes the value passed for it, else the
    value of ``SENTRYKIT_<NAME>``, else its default. A prefixed variable that names no setting
    is ignored.

    Frozen: an effective per-action configuration is produced by copying, never by mutating
    the global, so a per-action override cannot leak into unrelated calls.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    verbosity: Verbosity = "summary"
    arg_handling: ArgHandling = "lenient"
    fail_mode: FailMode = "closed"
    redaction: bool = True
    envelope_on_success: bool = True
    audit_sink: str | None = None
    counter_store: str | None = None
    hmac_key: SecretStr | None = None
    mask_default: MaskDefault = "hmac"
    audit_scope: AuditScope = "all"
    audit_detail: AuditDetail = "full"
    audit_unauthenticated: bool = False
    audit_unauthenticated_limit: int | None = None
    audit_completion: AuditCompletion = "off"

    @field_validator("audit_unauthenticated_limit", mode="before")
    @classmethod
    def _limit_is_a_positive_count(cls, value: object) -> object:
        """Refuse a limit that is not a count of at least one.

        Zero is refused rather than read as "write none": that is already spelled
        ``audit_unauthenticated=False``, and two spellings of off is one more than a reader
        of a deployment's configuration should have to know. A boolean is refused because
        ``True`` would otherwise be read as a limit of one.

        Args:
            value: The limit as it was passed or as the environment spelled it.

        Returns:
            The value unchanged, for the field's own validation to read as a whole number.

        Raises:
            ValueError: If the value is a boolean, or a number below one.
        """
        if isinstance(value, bool):
            raise ValueError(
                "expected a whole number of records per minute, not a flag; whether such "
                "records are written at all is audit_unauthenticated"
            )
        if not isinstance(value, int | float | str):
            return value
        try:
            # Whatever spells a number is compared as one. Anything else is left for the
            # field's own validation to refuse, in its own words.
            below_one = float(value) < 1
        except ValueError:
            return value
        if below_one:
            raise ValueError(
                "expected a positive number of records per minute; to write no record for "
                "a call with no principal, turn audit_unauthenticated off instead"
            )
        return value

    @model_validator(mode="before")
    @classmethod
    def _environment_fills_what_was_not_passed(cls, data: object) -> object:
        """Lay the values passed over the ones the environment supplies.

        Args:
            data: What the model is being built from.

        Returns:
            The same mapping with every setting the environment names and the caller did not.
        """
        if not isinstance(data, Mapping):
            return data
        return {**_from_environment(cls.model_fields), **data}


_settings: Settings | None = None
"""The cached process-wide settings. Loaded lazily, so importing sentrykit reads no env."""

_action_overrides: dict[str, SettingsOverrides] = {}
"""Per-action overrides, keyed by the normalized (bare id) spelling of the action."""


def _normalize_action(action: str) -> str:
    """Reduce an action name to the one spelling used as an override key.

    Args:
        action: A full Cedar uid (``Action::"tool.search"``) or a bare id (``tool.search``).

    Returns:
        The bare action id, so both spellings address the same override.
    """
    candidate = action.strip()
    match = _ACTION_UID_RE.match(candidate)
    return match.group("id") if match else candidate


def _describe(exc: ValidationError) -> str:
    """Render a pydantic validation failure as a message naming the offending fields.

    A bad ``SENTRYKIT_FAIL_MODE`` should read as a configuration mistake, not as a pydantic
    traceback the operator has to decode.

    Args:
        exc: The failure raised while building :class:`Settings`.

    Returns:
        A single-line, sentence-case description of every rejected field.
    """
    problems = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "<settings>"
        problems.append(f"{location}: {error['msg']}")
    return f"Invalid sentrykit settings (env prefix {ENV_PREFIX}): {'; '.join(problems)}"


def _build(overrides: SettingsOverrides) -> Settings:
    """Construct :class:`Settings` from the environment plus ``overrides``.

    Args:
        overrides: Fields to set explicitly; the environment supplies the rest.

    Returns:
        The validated settings.

    Raises:
        ConfigurationError: If any resolved value is invalid, or if ``overrides`` names a
            setting that does not exist. A misspelled name is refused rather than ignored:
            ``configure(fail_mod="closed")`` would otherwise report success and change
            nothing, and a security setting that silently did not apply is the worst kind.
    """
    unknown = sorted(set(overrides) - set(Settings.model_fields))
    if unknown:
        raise ConfigurationError(
            f"Unknown sentrykit setting(s): {', '.join(unknown)}; "
            f"expected any of {', '.join(sorted(Settings.model_fields))}"
        )
    try:
        return Settings(**overrides)
    except ValidationError as exc:
        raise ConfigurationError(_describe(exc)) from exc


def get_settings() -> Settings:
    """Return the process-wide settings, loading them from the environment on first use.

    Returns:
        The cached global :class:`Settings`.

    Raises:
        ConfigurationError: If an environment variable holds a value the model rejects.
    """
    global _settings
    if _settings is None:
        _settings = _build({})
        _logger.debug("Loaded settings from environment with prefix %s", ENV_PREFIX)
    return _settings


def configure(**overrides: Unpack[SettingsOverrides]) -> Settings:
    """Replace the process-wide settings with environment values plus ``overrides``.

    Args:
        **overrides: Fields to override on top of what the environment supplies.

    Returns:
        The newly installed global :class:`Settings`.

    Raises:
        ConfigurationError: If the resulting combination is invalid.
    """
    global _settings
    _settings = _build(overrides)
    _logger.debug("Configured settings explicitly; fields=%s", sorted(overrides))
    return _settings


def reset_settings() -> None:
    """Drop the cached global settings and every per-action override.

    Intended for tests and for hosts that reload configuration at runtime; the next
    :func:`get_settings` re-reads the environment.
    """
    global _settings
    _settings = None
    _action_overrides.clear()


def override_action(action: str, **overrides: Unpack[SettingsOverrides]) -> None:
    """Register settings that apply only to ``action``.

    Registering twice for the same action replaces the earlier override outright, so what
    applies to an action stays answerable by reading a single call.

    Args:
        action: The action this override applies to, either the bare id
            (``"tool.search_orders"``) or the full Cedar uid (``Action::"tool.search_orders"``).
            Both spellings resolve to the same override.
        **overrides: Fields to override for that action only.

    Raises:
        ConfigurationError: If an override names a setting that does not exist or holds a
            value the setting does not accept. Checked here, at registration, because the
            engine compares these values by equality: an unchecked ``fail_mode="Closed"`` is
            not ``"closed"``, so the action would run fail-*open* on a capital letter.
    """
    key = _normalize_action(action)
    validated = _build(overrides)
    # Stored as the validated values rather than as passed, so a key handed over as a plain
    # string is held as the ``SecretStr`` the setting declares and cannot be printed.
    checked = cast("SettingsOverrides", {name: getattr(validated, name) for name in overrides})
    _action_overrides[key] = checked
    _logger.debug("Registered settings override for action %s; fields=%s", key, sorted(overrides))


def clear_action_overrides() -> None:
    """Remove every per-action override, leaving the global settings in place."""
    _action_overrides.clear()


def settings_for(action: str | None = None) -> Settings:
    """Resolve the effective settings for ``action``.

    Args:
        action: The action being authorized, or ``None`` for the global settings.

    Returns:
        The global settings, with any override registered for ``action`` applied on top.
    """
    return apply_overrides(get_settings(), action)


def apply_overrides(base: Settings, action: str | None) -> Settings:
    """Layer the override registered for ``action`` on top of ``base``.

    Split out from :func:`settings_for` so a governor constructed with explicit settings
    still honors per-action overrides -- otherwise configuring a governor would silently
    disable a mechanism the host had already relied on.

    Args:
        base: The settings to start from.
        action: The action being authorized, in either spelling, or ``None``.

    Returns:
        ``base`` unchanged when nothing is registered for ``action``, otherwise a copy with
        the override applied.
    """
    if action is None or not _action_overrides:
        return base
    override = _action_overrides.get(_normalize_action(action))
    if not override:
        return base
    return base.model_copy(update=dict(override))
