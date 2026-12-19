"""``sentrykit.testing`` lets a host test its own policies, and `docs/testing.md` shows how.

Two halves. The first pins the helpers: each one decides a call the way the ``@protect``
wrapper would, passes when it should, fails when it should, and fails with a message a
developer can act on — which here means the message is the explanation, not "assert False".
None of them may run the protected callable or write an audit record, so the callables below
raise if they are ever invoked and the sink is checked for silence.

The second half runs the page. Every fenced ``python`` block in `docs/testing.md` is executed,
in order, in one namespace, and whatever it prints or raises is compared with the ``text``
block that follows it. The page is read, not transcribed: a transcription agrees with itself
forever, and what has to hold is that a reader who copies the page gets what it shows.
"""

from __future__ import annotations

import contextlib
import io
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Annotated

import pytest

from sentrykit import (
    ArgumentConstraint,
    AuthzDenied,
    ConfigurationError,
    ConstraintSet,
    Entity,
    EntityRef,
    NoContext,
    NoValidArguments,
    Principal,
    Sensitive,
    SentrykitError,
    current_environment,
    current_principal,
    install,
    protect,
)
from sentrykit.audit import AuditTrail
from sentrykit.cedar import PolicyEngine
from sentrykit.engine import Explanation, Governor
from sentrykit.stores.memory import InMemoryAuditSink
from sentrykit.testing import (
    as_principal,
    assert_allowed,
    assert_narrowed,
    assert_not_narrowed,
    assert_refused,
    explain,
    recorded,
)

POLICIES = """
@id("support-may-search-orders")
permit (
  principal in Role::"support",
  action == Action::"tool.search_orders",
  resource == Tool::"orders"
);

@id("support-may-use-the-desk")
permit (principal in Role::"support", action, resource == Resource::"desk");
"""

PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'

ALICE = Principal(
    id="alice",
    roles=("support",),
    constraints={
        'Action::"tool.search_orders"': ConstraintSet(
            arguments={
                "region": ArgumentConstraint(allow=("eu",), default="eu", policy="grant-eu-only"),
                "limit": ArgumentConstraint(
                    minimum=1, maximum=50, default=10, policy="grant-page-size"
                ),
            }
        ),
        "desk.lookup": ConstraintSet(
            arguments={
                "account": ArgumentConstraint(
                    allow=("acct-1",), default="acct-1", policy="grant-own-account"
                )
            }
        ),
    },
)
MALLORY = Principal(id="mallory", roles=("guest",))


@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    raise AssertionError("a testing helper must never invoke the protected callable")


@protect(action="desk.lookup", resource="desk")
def lookup(account: Annotated[str, Sensitive()], note: str = "") -> dict[str, object]:
    raise AssertionError("a testing helper must never invoke the protected callable")


@protect(action="desk.send", resource="desk")
def send(to: str, error: str = "", rejected: bool = False) -> dict[str, object]:
    raise AssertionError("a testing helper must never invoke the protected callable")


@protect(action="desk.fetch", resource="desk")
async def fetch(order_id: str) -> dict[str, object]:
    raise AssertionError("a testing helper must never invoke the protected callable")


@protect(action="desk.ping", resource="desk")
def ping(note: str = "") -> dict[str, object]:
    return {"note": note}


class Desk:
    """A protected method, to be asked about bound and unbound."""

    @protect(action="desk.close", resource="desk")
    def close(self, reason: str) -> dict[str, object]:
        raise AssertionError("a testing helper must never invoke the protected callable")


def unprotected(customer_id: str) -> dict[str, object]:
    return {}


@pytest.fixture
def sink() -> InMemoryAuditSink:
    """The audit sink the installed governor writes to, held so a test can read it."""
    return InMemoryAuditSink()


@pytest.fixture
def wired(sink: InMemoryAuditSink) -> Governor:
    """The policy set above, installed as the process default with an audit sink."""
    return install(
        POLICIES,
        entities=[
            Entity(EntityRef("Role", "support")),
            Entity(EntityRef("Tool", "orders")),
            Entity(EntityRef("Resource", "desk")),
        ],
        audit_sink=sink,
    )


def _message(raised: pytest.ExceptionInfo[AssertionError]) -> str:
    return str(raised.value)


# --- as_principal -------------------------------------------------------------------------


@pytest.mark.unit
def test_as_principal_establishes_the_principal_for_the_block_and_only_the_block() -> None:
    assert current_principal() is None

    with as_principal(ALICE) as who:
        assert who is ALICE
        assert current_principal() is ALICE

    assert current_principal() is None


@pytest.mark.unit
def test_as_principal_reads_a_bare_id_as_a_principal_with_nothing_granted() -> None:
    with as_principal("dana") as who:
        assert who == Principal(id="dana")
        assert current_principal() == Principal(id="dana")


@pytest.mark.unit
def test_as_principal_establishes_the_request_environment_too() -> None:
    with as_principal(ALICE, channel="agent", request_id="req-7"):
        assert current_environment()["channel"] == "agent"
        assert current_environment()["request_id"] == "req-7"


@pytest.mark.unit
def test_as_principal_restores_the_previous_principal_when_the_block_raises() -> None:
    with as_principal(MALLORY):
        with pytest.raises(RuntimeError), as_principal(ALICE):
            raise RuntimeError("the test body failed")
        assert current_principal() is MALLORY


# --- explain ------------------------------------------------------------------------------


@pytest.mark.unit
def test_explain_neither_invokes_the_callable_nor_writes_an_audit_record(
    wired: Governor, sink: InMemoryAuditSink
) -> None:
    allowed = explain(search_orders, customer_id="c-1", _as=ALICE)
    refused = explain(search_orders, customer_id="c-1", _as=MALLORY)

    assert isinstance(allowed, Explanation)
    assert allowed.allowed
    assert not refused.allowed
    assert sink.records == ()


@pytest.mark.unit
def test_explain_decides_for_the_ambient_principal_and_as_overrides_it(wired: Governor) -> None:
    with as_principal(ALICE):
        ambient = explain(search_orders, customer_id="c-1")
        overridden = explain(search_orders, customer_id="c-1", _as=MALLORY)

    assert ambient.principal == 'User::"alice"'
    assert ambient.allowed
    assert overridden.principal == 'User::"mallory"'
    assert not overridden.allowed


@pytest.mark.unit
def test_explain_takes_a_bare_id_for_as(wired: Governor) -> None:
    explanation = explain(search_orders, customer_id="c-1", _as="nobody-in-particular")

    assert explanation.principal == 'User::"nobody-in-particular"'
    assert explanation.outcome == "denied"


@pytest.mark.unit
def test_explain_binds_positional_arguments_as_the_call_would(wired: Governor) -> None:
    explanation = explain(search_orders, "c-1", "us", 25, _as=ALICE)

    assert explanation.proposed == {"customer_id": "c-1", "region": "us", "limit": 25}
    assert explanation.arguments == {"customer_id": "c-1", "region": "eu", "limit": 25}


@pytest.mark.unit
def test_explain_reports_a_call_with_no_principal_as_the_refusal_it_is(
    wired: Governor, sink: InMemoryAuditSink
) -> None:
    explanation = explain(search_orders, customer_id="c-1")

    assert not explanation.allowed
    assert explanation.error == "NoContext"
    # The same word the audit record uses for it, where the host asked for that record.
    assert explanation.outcome == "unauthenticated"
    assert explanation.principal is None
    assert explanation.action == 'Action::"tool.search_orders"'
    assert explanation.resource == 'Tool::"orders"'
    assert "(none established)" in explanation.render()
    assert sink.records == ()


@pytest.mark.unit
def test_explain_uses_the_governor_pinned_to_the_callable_over_the_installed_one(
    wired: Governor,
) -> None:
    pinned = Governor(PolicyEngine(PERMIT_ALL))

    @protect(action="anything.at.all", governor=pinned)
    def pinned_call(note: str = "") -> dict[str, object]:
        raise AssertionError("a testing helper must never invoke the protected callable")

    explanation = explain(pinned_call, note="hello", _as=MALLORY)

    assert explanation.allowed
    assert explanation.determining_policies == ("anyone",)


@pytest.mark.unit
def test_explain_asks_about_a_coroutine_function_without_awaiting_it(wired: Governor) -> None:
    explanation = explain(fetch, order_id="ord-1", _as=ALICE)

    assert explanation.allowed
    assert explanation.arguments == {"order_id": "ord-1"}


@pytest.mark.unit
def test_explain_asks_about_a_method_bound_or_unbound_and_never_proposes_the_receiver(
    wired: Governor,
) -> None:
    desk = Desk()

    bound = explain(desk.close, "end of day", _as=ALICE)
    unbound = explain(Desk.close, desk, reason="end of day", _as=ALICE)

    assert bound.proposed == {"reason": "end of day"}
    assert unbound.proposed == {"reason": "end of day"}
    assert bound.allowed and unbound.allowed


@pytest.mark.unit
def test_explain_refuses_to_guess_about_a_callable_that_is_not_protected(wired: Governor) -> None:
    with pytest.raises(ConfigurationError, match="unprotected is not a protected callable"):
        explain(unprotected, customer_id="c-1", _as=ALICE)


@pytest.mark.unit
def test_explain_raises_for_arguments_the_callable_could_not_be_called_with(
    wired: Governor,
) -> None:
    with pytest.raises(ConfigurationError, match="Cannot bind arguments"):
        explain(search_orders, customer_id="c-1", colour="blue", _as=ALICE)


@pytest.mark.unit
def test_explain_raises_when_no_governor_is_installed() -> None:
    with pytest.raises(ConfigurationError, match="No governor is installed"):
        explain(search_orders, customer_id="c-1", _as=ALICE)


# --- assert_allowed -----------------------------------------------------------------------


@pytest.mark.unit
def test_assert_allowed_passes_for_a_call_that_would_run_and_returns_the_explanation(
    wired: Governor,
) -> None:
    explanation = assert_allowed(search_orders, customer_id="c-1", limit=500, _as=ALICE)

    # Narrowed, and still allowed: a call whose arguments are adjusted is a call that runs.
    assert explanation.narrowed == ("limit",)


@pytest.mark.unit
def test_assert_allowed_fails_with_the_explanation_when_the_call_would_be_refused(
    wired: Governor,
) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_allowed(search_orders, customer_id="c-1", _as=MALLORY)

    message = _message(raised)
    assert message.startswith("expected the call to be allowed, and it would be refused\n\n")
    assert 'refused: Action::"tool.search_orders" on Tool::"orders"' in message
    assert 'principal:            User::"mallory"' in message
    assert "refused by:           AuthzDenied" in message
    assert "determining policies: (none)" in message


# --- assert_refused -----------------------------------------------------------------------


@pytest.mark.unit
def test_assert_refused_passes_for_a_refusal_of_any_kind_when_no_error_is_named(
    wired: Governor,
) -> None:
    at_the_gate = assert_refused(search_orders, customer_id="c-1", _as=MALLORY)
    on_the_arguments = assert_refused(search_orders, region="us", _as=ALICE)
    for_nobody = assert_refused(search_orders, customer_id="c-1")

    assert at_the_gate.error == "AuthzDenied"
    assert on_the_arguments.error == "NoValidArguments"
    assert for_nobody.error == "NoContext"


@pytest.mark.unit
@pytest.mark.parametrize(
    "error",
    [NoValidArguments, SentrykitError, "no-valid-arguments", "NoValidArguments"],
    ids=["the class", "a base class", "the audit outcome", "the error's name"],
)
def test_assert_refused_accepts_the_refusal_named_as(
    wired: Governor, error: type[BaseException] | str
) -> None:
    assert_refused(search_orders, region="us", _as=ALICE, error=error)


@pytest.mark.unit
def test_assert_refused_fails_with_the_explanation_when_the_call_would_run(
    wired: Governor,
) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_refused(search_orders, customer_id="c-1", _as=ALICE)

    message = _message(raised)
    assert message.startswith("expected the call to be refused, and it would be allowed\n\n")
    assert "determining policies: support-may-search-orders" in message
    assert "arguments:            customer_id='c-1', region='eu', limit=10" in message


@pytest.mark.unit
@pytest.mark.parametrize(
    ("error", "wanted"),
    [(AuthzDenied, "AuthzDenied"), (NoContext, "NoContext"), ("denied", "'denied'")],
    ids=["another class", "an unrelated class", "another outcome"],
)
def test_assert_refused_fails_when_the_call_is_refused_some_other_way(
    wired: Governor, error: type[BaseException] | str, wanted: str
) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_refused(search_orders, region="us", _as=ALICE, error=error)

    message = _message(raised)
    assert message.startswith(
        f"expected the refusal to be {wanted}, and it would be NoValidArguments "
        "(outcome 'no-valid-arguments')\n\n"
    )
    assert "region: Value is not one of the permitted values" in message


@pytest.mark.unit
def test_assert_refused_rejects_an_error_that_is_neither_a_class_nor_text(
    wired: Governor,
) -> None:
    with pytest.raises(ConfigurationError, match="error= must be an exception class"):
        assert_refused(search_orders, region="us", _as=ALICE, error=403)  # type: ignore[arg-type]


# --- assert_narrowed ----------------------------------------------------------------------


@pytest.mark.unit
def test_assert_narrowed_passes_when_a_proposed_value_would_not_survive(
    wired: Governor,
) -> None:
    explanation = assert_narrowed(search_orders, customer_id="c-1", limit=500, _as=ALICE)

    assert explanation.arguments == {"customer_id": "c-1", "limit": 10, "region": "eu"}


@pytest.mark.unit
def test_assert_narrowed_checks_the_final_values_and_the_rejected_names_it_is_given(
    wired: Governor,
) -> None:
    assert_narrowed(
        search_orders,
        customer_id="c-1",
        region="us",
        limit=500,
        _as=ALICE,
        to={"region": "eu", "limit": 10},
        rejected=("region", "limit"),
    )
    # One name may be given as text, and is not read as a collection of letters.
    assert_narrowed(search_orders, customer_id="c-1", limit=500, _as=ALICE, rejected="limit")


@pytest.mark.unit
def test_assert_narrowed_names_every_mismatch_and_then_shows_the_explanation(
    wired: Governor,
) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_narrowed(
            search_orders,
            customer_id="c-1",
            region="us",
            limit=500,
            _as=ALICE,
            to={"limit": 50, "region": "eu", "colour": "blue"},
            rejected=("limit",),
        )

    message = _message(raised)
    assert message.startswith(
        "the call would be narrowed, but not as expected:\n"
        "  limit: expected 50, and it would be 10\n"
        "  colour: expected 'blue', and no value would be passed for it\n"
        "  rejected: expected ['limit'], and it would be ['limit', 'region']\n\n"
        'allowed, narrowed: Action::"tool.search_orders" on Tool::"orders"\n'
    )
    assert "limit: Value is above the maximum of 50 [maximum, grant-page-size]" in message


@pytest.mark.unit
def test_assert_narrowed_does_not_let_true_stand_for_one(wired: Governor) -> None:
    with pytest.raises(AssertionError, match="limit: expected True, and it would be 1"):
        assert_narrowed(
            search_orders, customer_id="c-1", region="us", limit=1, _as=ALICE, to={"limit": True}
        )


@pytest.mark.unit
def test_assert_narrowed_fails_when_nothing_proposed_would_change(wired: Governor) -> None:
    with pytest.raises(AssertionError) as raised:
        # Defaults are filled in for the two arguments left out, and that is not narrowing.
        assert_narrowed(search_orders, customer_id="c-1", _as=ALICE)

    assert _message(raised).startswith(
        "expected at least one argument to be narrowed, and every proposed value would be "
        "passed as it was proposed\n\n"
    )


@pytest.mark.unit
def test_assert_narrowed_fails_when_the_call_would_be_refused_outright(wired: Governor) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_narrowed(search_orders, region="us", _as=ALICE)

    message = _message(raised)
    assert message.startswith(
        "expected the call to run on narrowed arguments, and it would be refused\n\n"
    )
    assert "outcome:              no-valid-arguments" in message


@pytest.mark.unit
def test_assert_narrowed_will_not_compare_a_sensitive_value_it_cannot_see(
    wired: Governor,
) -> None:
    # The narrowing itself is assertable; the value it was narrowed to is redacted.
    explanation = assert_narrowed(lookup, account="acct-2", note="n", _as=ALICE)
    assert explanation.arguments == {"account": "[redacted]", "note": "n"}

    with pytest.raises(ConfigurationError, match="to= names 'account', which is sensitive"):
        assert_narrowed(lookup, account="acct-2", note="n", _as=ALICE, to={"account": "acct-1"})


# --- assert_not_narrowed ------------------------------------------------------------------


@pytest.mark.unit
def test_assert_not_narrowed_passes_when_every_proposed_value_would_be_passed_on(
    wired: Governor,
) -> None:
    explanation = assert_not_narrowed(search_orders, customer_id="c-1", limit=25, _as=ALICE)

    # ``region`` was left out and filled from the grant, which takes nothing away.
    assert explanation.defaults_applied == {"region": "eu"}
    assert explanation.arguments == {"customer_id": "c-1", "limit": 25, "region": "eu"}


@pytest.mark.unit
def test_assert_not_narrowed_fails_naming_the_arguments_that_would_be_narrowed(
    wired: Governor,
) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_not_narrowed(search_orders, customer_id="c-1", region="us", limit=500, _as=ALICE)

    assert _message(raised).startswith(
        "expected every proposed argument to be passed as proposed, and region, limit would "
        "be narrowed\n\n"
    )


@pytest.mark.unit
def test_assert_not_narrowed_fails_when_the_call_would_be_refused(wired: Governor) -> None:
    with pytest.raises(AssertionError) as raised:
        assert_not_narrowed(search_orders, customer_id="c-1", _as=MALLORY)

    assert _message(raised).startswith(
        "expected the call to run as proposed, and it would be refused\n\n"
    )


# --- a helper's keyword that is also the callable's parameter -----------------------------


@pytest.mark.unit
def test_a_helper_option_that_is_also_a_parameter_is_refused_and_not_guessed_at(
    wired: Governor,
) -> None:
    with pytest.raises(ConfigurationError, match=r"to= is an option of assert_narrowed\(\)"):
        assert_narrowed(send, to="someone@example.com", _as=ALICE)
    with pytest.raises(ConfigurationError, match=r"rejected= is an option of assert_narrowed"):
        assert_narrowed(send, "someone@example.com", rejected=True, _as=ALICE)
    with pytest.raises(ConfigurationError, match=r"error= is an option of assert_refused\(\)"):
        assert_refused(send, "someone@example.com", error="oops", _as=MALLORY)


@pytest.mark.unit
def test_such_a_callable_is_still_asked_about_through_explain(wired: Governor) -> None:
    explanation = explain(send, to="someone@example.com", error="none", rejected=True, _as=ALICE)

    assert explanation.allowed
    assert explanation.proposed == {"to": "someone@example.com", "error": "none", "rejected": True}
    # And the helpers that take no such option have nothing to confuse it with.
    assert_allowed(send, to="someone@example.com", _as=ALICE)
    assert_refused(send, "someone@example.com", _as=MALLORY)


# --- recorded -----------------------------------------------------------------------------


@pytest.mark.unit
def test_recorded_collects_the_records_written_inside_the_block_and_no_others(
    wired: Governor, sink: InMemoryAuditSink
) -> None:
    ping(note="before", _as=ALICE)

    with recorded() as records:
        assert len(records) == 0
        ping(note="first", _as=ALICE)
        # Readable while the block is still running.
        assert [record.outcome for record in records] == ["allowed"]
        with pytest.raises(AuthzDenied):
            ping(note="second", _as=MALLORY)

    ping(note="after", _as=ALICE)

    assert [record.outcome for record in records] == ["allowed", "denied"]
    assert records[0].principal.id == "alice"
    assert records[-1].principal.id == "mallory"
    assert list(records[:1]) == [records[0]]
    assert len(sink.records) == 4


@pytest.mark.unit
def test_recorded_collects_nothing_from_the_helpers_because_they_record_nothing(
    wired: Governor,
) -> None:
    with recorded() as records:
        explain(search_orders, customer_id="c-1", _as=ALICE)
        assert_allowed(search_orders, customer_id="c-1", _as=ALICE)
        assert_refused(search_orders, customer_id="c-1", _as=MALLORY)
        assert_narrowed(search_orders, customer_id="c-1", limit=500, _as=ALICE)
        assert_not_narrowed(search_orders, customer_id="c-1", _as=ALICE)

    assert list(records) == []
    assert repr(records) == "[]"


@pytest.mark.unit
def test_recorded_reads_the_governor_it_is_given_and_changes_nothing_about_it() -> None:
    pinned_sink = InMemoryAuditSink()
    trail = AuditTrail(pinned_sink)
    pinned = Governor(PolicyEngine(PERMIT_ALL), audit=trail)

    @protect(action="pinned.call", governor=pinned)
    def pinned_call(note: str = "") -> dict[str, object]:
        return {"note": note}

    with recorded(pinned) as records:
        pinned_call(note="hello", _as=MALLORY)

    assert [record.action for record in records] == ['Action::"pinned.call"']
    assert pinned.audit is trail
    assert trail.sink is pinned_sink
    assert pinned_sink.records == tuple(records)


@pytest.mark.unit
def test_recorded_says_what_to_wire_when_there_is_no_audit_sink_to_read() -> None:
    install(PERMIT_ALL)

    with pytest.raises(ConfigurationError, match='audit_sink="memory://"'), recorded():
        pytest.fail("the block must not run without a sink to read")


# --- the module asks nothing of a test framework ------------------------------------------


@pytest.mark.unit
def test_the_helpers_import_and_work_where_pytest_cannot_be_imported() -> None:
    # ``sys.modules[name] = None`` makes ``import name`` raise, which is the closest a process
    # that has pytest installed can come to one that does not.
    program = textwrap.dedent(
        """
        import sys

        for blocked in ("pytest", "_pytest", "unittest"):
            sys.modules[blocked] = None

        from sentrykit import Principal, install, protect
        from sentrykit.testing import as_principal, assert_allowed, assert_refused

        install('permit (principal == User::"alice", action, resource);')

        @protect(action="desk.ping")
        def ping(note: str = "") -> dict:
            raise SystemExit("invoked")

        with as_principal("alice"):
            assert_allowed(ping, note="hello")
        try:
            assert_allowed(ping, _as=Principal(id="mallory"))
        except AssertionError as failure:
            assert "it would be refused" in str(failure)
        else:
            raise SystemExit("did not fail")
        assert_refused(ping, _as="mallory")
        print("ok")
        """
    )

    finished = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, check=False
    )

    assert finished.returncode == 0, finished.stderr
    assert finished.stdout.strip() == "ok"


# --- docs/testing.md ----------------------------------------------------------------------

PAGE = Path(__file__).resolve().parents[2] / "docs" / "testing.md"
"""The page the remaining tests run, read rather than transcribed."""


def _fenced_blocks(page: Path) -> list[tuple[str, str]]:
    """Return every fenced block on ``page`` as ``(language, body)``, in page order."""
    return re.findall(r"^```([a-z]*)\n(.*?)^```", page.read_text(encoding="utf-8"), re.S | re.M)


def _run(source: str, namespace: dict[str, object]) -> str:
    """Execute one documented example and return what a reader would see it produce.

    Returns:
        Whatever the example printed, or — for an example the page shows failing — the
        ``AssertionError`` line and message a test runner would print for it.
    """
    printed = io.StringIO()
    try:
        with contextlib.redirect_stdout(printed):
            exec(compile(source, str(PAGE), "exec"), namespace)
    except AssertionError as failure:
        return f"AssertionError: {failure}"
    return printed.getvalue().rstrip("\n")


@pytest.mark.unit
def test_every_example_on_the_testing_page_runs_and_produces_what_the_page_shows() -> None:
    blocks = _fenced_blocks(PAGE)
    namespace: dict[str, object] = {"__name__": "documented_examples"}
    examples = 0
    shown = 0

    for index, (language, body) in enumerate(blocks):
        if language != "python":
            continue
        examples += 1
        produced = _run(body, namespace)
        following = blocks[index + 1] if index + 1 < len(blocks) else ("", "")
        if following[0] == "text":
            shown += 1
            assert produced == following[1].rstrip("\n"), f"example {examples} on {PAGE.name}"
        else:
            assert produced == "", (
                f"example {examples} on {PAGE.name} produced output the page does not show:\n"
                f"{produced}"
            )

    # Guards against the page losing its examples, or its fences changing so that none match.
    assert examples >= 8
    assert shown >= 3


@pytest.mark.unit
def test_the_testing_page_shows_only_python_and_the_output_of_python() -> None:
    # A block in any other language would be an example nothing runs.
    assert {language for language, _ in _fenced_blocks(PAGE)} == {"python", "text"}
