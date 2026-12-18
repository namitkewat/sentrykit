"""What an agent boundary tells the model about a narrowed call, and whose identity it reads.

Three places where the report or the identity could come out wrong without the decision
itself being wrong: a tool that calls another protected callable, a tool whose declared
return type has no room for the report, and an MCP request that carries an identity in two
places.
"""

from __future__ import annotations

from typing import Any, TypedDict

import pytest

pytest.importorskip("mcp")

from sentrykit.envelope import ENVELOPE_KEY, EnvelopeRecorder, record_decisions
from sentrykit.errors import ConfigurationError
from sentrykit.integrations.mcp import (
    MCPProvider,
    _carries_envelope,
    _effective_provider,
    _fitting,
    _reported_in_band,
)


class Refund(TypedDict):
    region: str
    refund_id: str


def open_result(region: str) -> dict[str, object]:
    return {}


def bare_result(region: str) -> dict:  # type: ignore[type-arg]
    return {}


def unannotated(region: str):
    return {}


def counted(region: str) -> dict[str, int]:
    return {}


def typed(region: str) -> Refund:
    return {"region": region, "refund_id": "rf-1"}


def listed(region: str) -> list[str]:
    return []


# --- a declared return type with no room for the report -------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize(
    ("tool", "carries"),
    [
        (open_result, True),
        (bare_result, True),
        (unannotated, True),
        (counted, False),
        (typed, False),
        (listed, False),
    ],
)
def test_only_an_open_mapping_is_treated_as_having_room_for_the_envelope(
    tool: Any, carries: bool
) -> None:
    assert _carries_envelope(tool) is carries


@pytest.mark.integration
def test_the_envelope_is_taken_back_out_of_a_result_whose_type_cannot_hold_it() -> None:
    recorder = record_decisions()
    try:
        recorder.last_was_in_band = True
        result = {"count": 3, ENVELOPE_KEY: {"decision": "allow"}}

        fitted = _fitting(result, carries=False)

        assert fitted == {"count": 3}
        assert ENVELOPE_KEY in result  # the tool's own object is left alone
        # ...and the boundary is told the result no longer speaks for itself, so the
        # narrowing is reported out of band instead of being lost.
        assert recorder.last_was_in_band is False
    finally:
        recorder.close()


@pytest.mark.integration
def test_a_result_that_can_hold_the_envelope_keeps_it() -> None:
    result = {"rows": [], ENVELOPE_KEY: {"decision": "allow"}}

    assert _fitting(result, carries=True) is result


# --- a tool that calls another protected callable -------------------------------------------


class _Envelope:
    def __init__(self, *narrowed: str) -> None:
        self.narrowed_arguments = narrowed


@pytest.mark.integration
def test_narrowing_inside_a_composite_tool_is_not_treated_as_already_reported() -> None:
    recorder = EnvelopeRecorder()
    recorder.last_was_in_band = True
    # The outer tool's own envelope narrowed nothing; a call it made narrowed ``region``.
    recorder.envelope = _Envelope()  # type: ignore[assignment]

    assert _reported_in_band(recorder, ["region"]) is False


@pytest.mark.integration
def test_narrowing_the_result_itself_names_is_already_reported() -> None:
    recorder = EnvelopeRecorder()
    recorder.last_was_in_band = True
    recorder.envelope = _Envelope("region")  # type: ignore[assignment]

    assert _reported_in_band(recorder, ["region"]) is True


# --- identity on an MCP request -------------------------------------------------------------


class _Transport:
    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = headers


class _Context:
    def __init__(self, meta: dict[str, object], request: object | None) -> None:
        self.meta = meta
        self.request = request


@pytest.mark.integration
def test_the_transports_header_answers_before_the_clients_meta() -> None:
    provider = MCPProvider(identify=lambda request: None)
    over_http = _Context(
        {"x-sentrykit-principal": "dana"}, _Transport({"X-Sentrykit-Principal": "alice"})
    )

    assert provider.read_header(over_http, "x-sentrykit-principal") == "alice"  # type: ignore[arg-type]


@pytest.mark.integration
def test_a_transport_that_did_not_carry_it_is_not_overridden_by_meta() -> None:
    provider = MCPProvider(identify=lambda request: None)
    over_http = _Context({"x-sentrykit-principal": "dana"}, _Transport({}))

    assert provider.read_header(over_http, "x-sentrykit-principal") is None  # type: ignore[arg-type]


@pytest.mark.integration
def test_where_there_is_no_transport_meta_is_all_there_is() -> None:
    provider = MCPProvider(identify=lambda request: None)
    over_stdio = _Context({"x-sentrykit-principal": "dana"}, None)

    assert provider.read_header(over_stdio, "x-sentrykit-principal") == "dana"  # type: ignore[arg-type]


@pytest.mark.integration
def test_an_mcp_server_with_no_provider_anywhere_is_an_error_not_a_default() -> None:
    with pytest.raises(ConfigurationError, match="no context provider"):
        _effective_provider(None)
