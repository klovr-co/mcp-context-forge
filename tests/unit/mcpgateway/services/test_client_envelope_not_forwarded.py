# -*- coding: utf-8 -*-
"""The downstream client's protocol envelope in ``_meta`` is never forwarded upstream.

A 2026-07-28 client stamps its protocol version, client info and capabilities into
every request's ``_meta``. Forwarding them breaks handshake-era upstreams: one
rejects any body-borne version (-32022), another rejects a body version that
disagrees with the negotiated ``MCP-Protocol-Version`` header. The SDK's own
handshake-era server refuses such a request too, which is what these tests call.
A modern upstream gets the gateway's own envelope instead.

Every test runs through both ways the gateway opens an upstream session, per call
and pooled.
"""

# Standard
import json

# Third-Party
from mcp.server.mcpserver import Context
from mcp.shared.exceptions import MCPError
import pytest

# First-Party
from mcpgateway.services.prompt_service import _get_prompt_with_meta
from mcpgateway.services.resource_service import _read_resource_with_meta

# Local
from .test_relay_elicitation_capability import call, CAN_BE_ASKED, client_meta, ENVELOPE_KEYS, received_by, seen_by_tool, server, upstream  # noqa: F401  (upstream is a fixture)


@server.prompt()
def received_prompt(ctx: Context) -> str:
    """Report what this prompts/get carried."""
    return received_by(ctx)


@server.resource("airline://received/{what}")
def received_resource(what: str, ctx: Context) -> str:
    """Report what this resources/read carried."""
    return received_by(ctx)


@pytest.mark.asyncio
async def test_a_handshake_era_upstream_sees_no_envelope_on_a_tool_call(upstream):
    async with upstream(modern=False) as session:
        seen = await seen_by_tool(session, CAN_BE_ASKED)
    assert seen["envelope"] == []
    assert seen["traceparent"] == "t"


@pytest.mark.asyncio
async def test_a_handshake_era_upstream_sees_no_envelope_when_the_envelope_was_all_the_meta(upstream):
    async with upstream(modern=False) as session:
        seen = await seen_by_tool(session, client_meta({}))
    assert seen["envelope"] == []


@pytest.mark.asyncio
async def test_a_handshake_era_upstream_sees_no_envelope_on_a_prompt(upstream):
    async with upstream(modern=False) as session:
        result = await _get_prompt_with_meta(session, "received_prompt", None, dict(CAN_BE_ASKED))
    seen = json.loads(result.messages[0].content.text)
    assert seen["envelope"] == []
    assert seen["traceparent"] == "t"


@pytest.mark.asyncio
async def test_a_handshake_era_upstream_sees_no_envelope_on_a_resource(upstream):
    async with upstream(modern=False) as session:
        result = await _read_resource_with_meta(session, "airline://received/it", dict(CAN_BE_ASKED))
    seen = json.loads(result.contents[0].text)
    assert seen["envelope"] == []
    assert seen["traceparent"] == "t"


@pytest.mark.asyncio
async def test_a_handshake_era_upstream_is_told_nothing_new(upstream):
    async with upstream(modern=False) as session:
        with pytest.raises(MCPError, match="did not declare the form elicitation capability"):
            await call(session, "book", {"flight": "MH1"}, meta=CAN_BE_ASKED)


@pytest.mark.asyncio
async def test_a_modern_upstream_sees_the_gateways_envelope_not_the_callers(upstream):
    async with upstream(modern=True) as session:
        seen = await seen_by_tool(session, CAN_BE_ASKED)
    assert seen["envelope"] == sorted(ENVELOPE_KEYS)
    assert seen["client"] != "claude-ai"
    assert seen["traceparent"] == "t"
