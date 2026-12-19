"""Budgets — how much of an action may be spent in a window, declared in reviewed policy.

Cedar answers a boolean question about one request, and it cannot count: nothing in a policy
can say "five hundred a day" or "twenty calls a minute", because the evaluator holds no state
between requests. A budget is that statement, written beside the permit it bounds::

    @id("refunds-daily")
    @budget("{\\"limit\\": 500, \\"per\\": \\"day\\", \\"of\\": \\"amount\\"}")
    permit (principal in Role::"support", action == Action::"refunds.issue", resource);

The declaration lives in the policy file, so the number changes by review. What it is counted
against lives in a :class:`~sentrykit.stores.base.CounterStore`, which is the one piece of
state the decision path writes.

This module holds the declaration and the arithmetic, and no store: :func:`parse_budget` reads
an annotation at load, :func:`amount_of` reads what one call would spend, and
:class:`BudgetCharge` is the line a counter store is asked to apply.

Three properties are fixed here because every backend has to agree on them:

* **Decimal arithmetic, end to end.** A limit and an amount are read through ``str`` into
  :class:`~decimal.Decimal`, so ``0.1 + 0.2`` is ``0.3`` and a sum cannot drift past its
  limit. Money is best counted in whole minor units all the same: a float that already holds
  a rounding error arrives carrying it.
* **Fixed windows, aligned to the epoch.** A day is a UTC day and a minute starts on the
  minute, so every worker computes the same window from the same clock with nothing to
  coordinate. The price is the boundary: a caller who spends a whole budget at the end of one
  window and another at the start of the next has spent twice the limit in a short span.
* **An amount that cannot be counted is not spent.** A value that is not a finite,
  non-negative number has no place in a sum, and a negative one would add room.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Context, Decimal, InvalidOperation
from typing import Final, Literal

from sentrykit.errors import ConfigurationError

__all__ = [
    "BUDGET_ANNOTATION",
    "EVERYONE",
    "Budget",
    "BudgetCharge",
    "BudgetScope",
    "BudgetStatus",
    "BudgetUse",
    "ChargeResult",
    "amount_of",
    "decimal_text",
    "parse_budget",
    "spend",
]

BUDGET_ANNOTATION: Final = "budget"
"""The Cedar annotation a budget is declared in.

One JSON object per policy, for the reason ``@constraints`` carries one: Cedar rejects a
repeated annotation key outright.
"""

BudgetScope = Literal["principal", "everyone"]
"""Whose spending a budget counts: each principal's own, or every caller's together."""

BudgetStatus = Literal["charged", "exhausted", "not-charged", "available"]
"""How one call met one budget.

``charged`` — the amount was spent. ``exhausted`` — the budget had no room for it, and
nothing was spent. ``not-charged`` — the counter store failed and the call went ahead under
``fail_mode="open"``. ``available`` — a question was asked and the budget has room; nothing
was spent, because nobody made the call.
"""

EVERYONE: Final = "*"
"""The subject a shared budget is counted under. Not a Cedar uid, so it cannot collide with a
principal's."""

_PERIODS: Final[dict[str, int]] = {"minute": 60, "hour": 3600, "day": 86400}
"""The named windows, in seconds."""

_PERIOD_NAMES: Final[dict[int, str]] = {seconds: name for name, seconds in _PERIODS.items()}

_KEYS: Final = frozenset({"limit", "per", "of", "scope"})
"""Every key a declaration may carry."""

_SCOPES: Final[tuple[BudgetScope, ...]] = ("principal", "everyone")

_LARGEST_EXPONENT: Final = 30
"""A limit or an amount is below ten to the power after this one."""

_DECIMAL_PLACES: Final = 18
"""A limit or an amount carries at most this many decimal places."""

_EXACT: Final = Context(prec=64)
"""The context sums are made in.

A limit and an amount are both held to :data:`_LARGEST_EXPONENT` and
:data:`_DECIMAL_PLACES`, and usage never exceeds its limit, so no sum has more than fifty
digits and none is rounded here.
"""


def _in_range(value: Decimal) -> bool:
    """Whether a finite number is small and coarse enough to be summed exactly."""
    if value.is_zero():
        return True
    exponent = value.as_tuple().exponent
    return (
        isinstance(exponent, int)
        and exponent >= -_DECIMAL_PLACES
        and value.adjusted() <= _LARGEST_EXPONENT
    )


def spend(used: Decimal, amount: Decimal) -> Decimal:
    """Add an amount to a usage, exactly.

    The one addition every counter store makes, kept here so that two backends cannot round
    the same sum differently.

    Args:
        used: What a window holds.
        amount: What one call would add.

    Returns:
        The sum, unrounded.
    """
    return _EXACT.add(used, amount)


def decimal_text(value: Decimal) -> str:
    """Render a number as plain digits, never in exponent form.

    The spelling a record and a counter store both keep, so ``1E+2`` and ``100`` are not two
    renderings of one usage.

    Args:
        value: A finite number.

    Returns:
        The digits, with a decimal point only where the number has a fractional part or was
        written with one.
    """
    return format(value, "f")


def amount_of(value: object) -> Decimal | None:
    """Read what one argument value would spend, or say that it cannot be counted.

    Args:
        value: The value the callable would receive for the metered argument.

    Returns:
        The amount, or ``None`` for anything that is not a finite number of zero or more: a
        ``bool`` (which Python counts as an ``int``, and nobody means as an amount), text,
        ``None``, NaN, an infinity, a negative number, and a number too large or too fine to
        be summed exactly.
    """
    if isinstance(value, bool) or not isinstance(value, int | float | Decimal):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        amount = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError):  # pragma: no cover - a finite number always reads
        return None
    if not amount.is_finite() or amount < 0 or not _in_range(amount):
        return None
    return amount


@dataclass(frozen=True, slots=True)
class Budget:
    """One declared budget: how much, of what, in how long, counted for whom.

    Attributes:
        limit: The most that may be spent in one window.
        per: The window's length in seconds.
        of: The argument whose decided value is summed, or ``None`` to count calls.
        scope: ``principal`` when each principal has a budget of their own, ``everyone`` when
            one budget is shared by every caller the declaring permit matches.
    """

    limit: Decimal
    per: int
    of: str | None = None
    scope: BudgetScope = "principal"

    @property
    def period(self) -> str:
        """The window in words: ``minute``, ``hour``, ``day``, or a number of seconds."""
        return _PERIOD_NAMES.get(self.per, f"{self.per} seconds")

    def window_start(self, now: datetime) -> int:
        """The start of the window ``now`` falls in, in seconds since the epoch.

        Windows are fixed and aligned to the epoch, so the answer depends on the clock alone
        and every process computes the same one. A naive ``now`` is read as UTC, as every
        other timestamp in a decision is.

        Args:
            now: The moment a call is decided at.

        Returns:
            The window's first second.
        """
        moment = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
        return math.floor(moment.timestamp() / self.per) * self.per

    def subject(self, principal: str) -> str:
        """Whose usage a call by ``principal`` counts against.

        Args:
            principal: The calling principal's Cedar uid.

        Returns:
            The uid for a per-principal budget, and :data:`EVERYONE` for a shared one.
        """
        return principal if self.scope == "principal" else EVERYONE

    def describe(self) -> str:
        """Say the budget in one phrase, as a report prints it.

        Returns:
            For example ``500 of amount per day, for each principal`` or ``20 calls per
            minute, shared by everyone``.
        """
        what = "calls" if self.of is None else f"of {self.of}"
        whose = "for each principal" if self.scope == "principal" else "shared by everyone"
        return f"{decimal_text(self.limit)} {what} per {self.period}, {whose}"


def parse_budget(declaration: str | None, *, policy: str) -> Budget:
    """Parse a budget declared in reviewed policy text.

    A budget is one compact JSON object::

        {"limit": 500, "per": "day", "of": "amount", "scope": "principal"}

    ``limit`` and ``per`` are required. It reaches sentrykit as a Cedar annotation value, and
    Cedar type-checks annotation values not at all, so every check is made here, at load: a
    declaration that is malformed fails the wiring, where one that was skipped would leave a
    reviewer believing a limit exists.

    Args:
        declaration: The annotation's value. A valueless annotation arrives as ``None``.
        policy: Id of the policy that carried it, for the error message.

    Returns:
        The declared budget.

    Raises:
        ConfigurationError: If the declaration is absent, is not a JSON object, repeats a
            key, carries a key a budget does not have, leaves out ``limit`` or ``per``, or
            holds a value of the wrong type — a limit that is not a positive finite number,
            a window that is neither a named one nor a positive whole number of seconds, an
            argument name that is not text, or a scope that is not one of the two.
    """
    if declaration is None or not declaration.strip():
        raise ConfigurationError(f"policy {policy!r} declares an empty budget")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        # JSON allows a key twice and a parser keeps the last, which would read
        # ``{"limit": 500, "limit": 500000}`` as the larger number with the smaller one
        # sitting first in the file for a reviewer to find.
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            raise ConfigurationError(
                f"policy {policy!r} declares a budget that names "
                f"{', '.join(map(repr, repeated))} more than once"
            )
        return dict(pairs)

    def not_a_number(spelling: str) -> object:
        # ``NaN`` and ``Infinity`` are not JSON, and Python's reader accepts them anyway.
        raise ConfigurationError(
            f"policy {policy!r} declares a budget holding {spelling}, which is not a number "
            "a limit can be"
        )

    try:
        # Read as ``Decimal`` and never through ``float``: ``0.1`` has to mean a tenth.
        parsed = json.loads(
            declaration,
            object_pairs_hook=unique,
            parse_float=Decimal,
            parse_constant=not_a_number,
        )
    except json.JSONDecodeError as exc:
        raise ConfigurationError(
            f"policy {policy!r} declares a budget that is not valid JSON: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ConfigurationError(
            f"policy {policy!r} declares a budget that is not a JSON object; "
            'expected {"limit": <number>, "per": "day"}'
        )

    unknown = sorted(set(parsed) - _KEYS)
    if unknown:
        raise ConfigurationError(
            f"policy {policy!r} declares a budget with {', '.join(map(repr, unknown))}, "
            f"which a budget does not have; expected {', '.join(sorted(_KEYS))}"
        )
    missing = [key for key in ("limit", "per") if key not in parsed]
    if missing:
        raise ConfigurationError(
            f"policy {policy!r} declares a budget without {' or '.join(map(repr, missing))}; "
            "both are required"
        )

    return Budget(
        limit=_limit(parsed["limit"], policy),
        per=_window(parsed["per"], policy),
        of=_argument(parsed.get("of"), policy),
        scope=_scope(parsed.get("scope", "principal"), policy),
    )


def _limit(value: object, policy: str) -> Decimal:
    """Read a declared limit: a positive, finite number that can be summed exactly."""
    # ``bool`` first: it is an ``int`` in Python, and ``true`` is not a limit of one.
    if isinstance(value, bool) or not isinstance(value, int | Decimal):
        raise ConfigurationError(f"policy {policy!r} declares a budget whose limit is not a number")
    limit = Decimal(value)
    if not limit.is_finite() or limit <= 0:
        raise ConfigurationError(
            f"policy {policy!r} declares a budget whose limit is not a positive finite number; "
            "a budget of nothing is a forbid, and is written as one"
        )
    if not _in_range(limit):
        raise ConfigurationError(
            f"policy {policy!r} declares a budget whose limit cannot be counted exactly: it "
            f"has more than {_DECIMAL_PLACES} decimal places or more than "
            f"{_LARGEST_EXPONENT + 1} digits before them"
        )
    return limit


def _window(value: object, policy: str) -> int:
    """Read a declared window: a named one, or a positive whole number of seconds."""
    if isinstance(value, str):
        seconds = _PERIODS.get(value)
        if seconds is None:
            raise ConfigurationError(
                f"policy {policy!r} declares a budget per {value!r}; expected "
                f"{', '.join(map(repr, _PERIODS))} or a positive whole number of seconds"
            )
        return seconds
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigurationError(
            f"policy {policy!r} declares a budget whose window is not "
            f"{', '.join(map(repr, _PERIODS))} or a positive whole number of seconds"
        )
    return value


def _argument(value: object, policy: str) -> str | None:
    """Read the argument a budget sums, or ``None`` for one that counts calls."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(
            f"policy {policy!r} declares a budget whose 'of' is not the name of an argument; "
            "leave it out to count calls"
        )
    return value


def _scope(value: object, policy: str) -> BudgetScope:
    """Read whose spending a budget counts."""
    for scope in _SCOPES:
        if value == scope and isinstance(value, str):
            return scope
    raise ConfigurationError(
        f"policy {policy!r} declares a budget whose scope is not {' or '.join(map(repr, _SCOPES))}"
    )


@dataclass(frozen=True, slots=True)
class BudgetCharge:
    """One budget's share of one call, as a counter store is asked to apply it.

    Everything a store needs and nothing it has to work out: which counter, which window,
    how much the window may hold and how much this call adds. A store keeps one number per
    ``(key, subject, window_start)``.

    Attributes:
        key: The id of the policy that declares the budget. It is the declared ``@id``, so
            the counter stays where it is when the policy file is edited.
        subject: Whose usage this is: a principal's Cedar uid, or :data:`EVERYONE` for a
            shared budget.
        window_start: The first second of the window, in seconds since the epoch.
        window_seconds: The window's length. A window is over, and its counter may be
            dropped, once ``window_start + window_seconds`` has passed.
        limit: The most the window may hold.
        amount: What this call adds. Never negative.
    """

    key: str
    subject: str
    window_start: int
    window_seconds: int
    limit: Decimal
    amount: Decimal

    @property
    def window_end(self) -> int:
        """The first second after the window, in seconds since the epoch."""
        return self.window_start + self.window_seconds


@dataclass(frozen=True, slots=True)
class ChargeResult:
    """What a counter store did with one charge.

    Attributes:
        charged: Whether every budget had room and all of them were spent. When false,
            nothing was spent at all.
        usage: One number per charge, in the order they were given. After a charge that was
            applied it is the window's usage including this call; after one that was not, it
            is the usage as it stood.
    """

    charged: bool
    usage: tuple[Decimal, ...]


@dataclass(frozen=True, slots=True)
class BudgetUse:
    """How one call met one budget: what it would spend, and what came of it.

    Attributes:
        policy: The id of the policy that declares the budget.
        budget: The declaration.
        window_start: The first second of the window the call fell in, in seconds since the
            epoch.
        amount: What the call spends: one for a budget that counts calls, the metered
            argument's value for one that sums.
        value: The metered argument's value exactly as the callable receives it, kept so a
            record can mask the amount the way that argument is masked. ``None`` for a
            budget that counts calls.
        status: What happened.
        used: The window's usage: after the charge when :attr:`status` is ``charged``, as it
            stood otherwise, and ``None`` when the counter store could not say.
    """

    policy: str
    budget: Budget
    window_start: int
    amount: Decimal
    value: object = None
    status: BudgetStatus = "available"
    used: Decimal | None = None

    @property
    def resets_at(self) -> int:
        """The first second of the next window, in seconds since the epoch."""
        return self.window_start + self.budget.per

    @property
    def fits(self) -> bool:
        """Whether the budget has room for this call, as far as the usage is known."""
        if self.used is None:
            return True
        spent = self.used if self.status == "charged" else spend(self.used, self.amount)
        return spent <= self.budget.limit

    @property
    def remaining(self) -> Decimal | None:
        """What the window has left, or ``None`` when its usage is not known."""
        if self.used is None:
            return None
        return max(self.budget.limit - self.used, Decimal(0))

    def charge(self, principal: str) -> BudgetCharge:
        """Build the line a counter store is asked to apply for this budget.

        Args:
            principal: The calling principal's Cedar uid.

        Returns:
            The charge: this budget's counter, the window the call fell in, the limit and the
            amount.
        """
        return BudgetCharge(
            key=self.policy,
            subject=self.budget.subject(principal),
            window_start=self.window_start,
            window_seconds=self.budget.per,
            limit=self.budget.limit,
            amount=self.amount,
        )

    def as_record(self, mask: Callable[[str, object], object] | None = None) -> dict[str, str]:
        """Render for the audit record's ``budgets`` field.

        Every value is text, numbers included, so a record reads the same in every JSON
        reader and a usage is never re-rounded on the way back in. The only argument value
        here is the amount spent, and only on a call that spent it.

        Args:
            mask: Masks a value under the metered argument's name, when that argument is
                sensitive. The amount and the usage are both passed through it: a usage is a
                sum of amounts, and the difference between two records is one of them.

        Returns:
            The policy id, the status, the limit, the window and the scope; the usage where
            it is known; and what was charged, on a call that was charged.
        """

        def shown(value: object, text: str) -> str:
            return text if mask is None else str(mask(self.budget.of or "", value))

        rendered: dict[str, str] = {
            "policy": self.policy,
            "status": self.status,
            "limit": decimal_text(self.budget.limit),
            "window": str(self.budget.per),
            "window_start": str(self.window_start),
            "scope": self.budget.scope,
        }
        if self.budget.of is not None:
            rendered["of"] = self.budget.of
        if self.status == "charged":
            charged = decimal_text(self.amount)
            rendered["charged"] = shown(charged if self.value is None else self.value, charged)
        if self.used is not None:
            used = decimal_text(self.used)
            rendered["used"] = shown(used, used)
        return rendered
