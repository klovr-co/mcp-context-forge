# -*- coding: utf-8 -*-
"""An upstream call tells a modern upstream that the calling client can be asked for input.

A server built with the MCP SDK asks a form question only of a client that declared
the elicitation capability, and refuses the call otherwise. The gateway relays the
question (``InputRequiredResult``) to the client, so its upstream call declares what
that client declared.

Every test calls a real in-process SDK server through the two ways the gateway
opens an upstream session: per call (``mcp_proxy_client``) and pooled per
downstream session (``UpstreamSessionRegistry``).
"""

# Standard
import asyncio
from contextlib import asynccontextmanager
import json
from typing import Annotated
from unittest.mock import AsyncMock, MagicMock

# Third-Party
from mcp.server.mcpserver import Context, Elicit, MCPServer, Resolve
from mcp.shared.exceptions import MCPError
from mcp_types import CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY, ElicitResult, InputRequiredResult, PROTOCOL_VERSION_META_KEY
from pydantic import BaseModel
import pytest

# First-Party
from mcpgateway.config import settings
from mcpgateway.services import upstream_session_registry as pooled
from mcpgateway.services.tool_service import _call_upstream_tool
from mcpgateway.utils import mcp_proxy_client as per_call

MODERN = "2026-07-28"
ENVELOPE_KEYS = (PROTOCOL_VERSION_META_KEY, CLIENT_INFO_META_KEY, CLIENT_CAPABILITIES_META_KEY)

server = MCPServer("airline")


class Seat(BaseModel):
    seat: str


def which_seat() -> Elicit[Seat]:
    return Elicit("Which seat?", Seat)


def received_by(ctx: Context) -> str:
    """Report the envelope a request carried and the elicitation capability the server was told."""
    meta = dict(ctx.request_context.meta or {})
    told = ctx.client_capabilities
    return json.dumps(
        {
            "envelope": sorted(key for key in meta if key in ENVELOPE_KEYS),
            "client": (meta.get(CLIENT_INFO_META_KEY) or {}).get("name"),
            "traceparent": meta.get("traceparent"),
            "elicitation": None if told is None or told.elicitation is None else sorted(told.elicitation.model_dump(exclude_none=True)),
        }
    )


@server.tool()
def book(flight: str, seat: Annotated[Seat, Resolve(which_seat)]) -> str:
    """Book a flight; the seat is asked from the person."""
    return f"booked:{flight}:{seat.seat}"


@server.tool()
def received(ctx: Context) -> str:
    """Report what this tools/call carried."""
    return received_by(ctx)


def client_meta(capabilities, **other):
    return {PROTOCOL_VERSION_META_KEY: MODERN, CLIENT_INFO_META_KEY: {"name": "claude-ai", "version": "1"}, CLIENT_CAPABILITIES_META_KEY: capabilities, **other}


CAN_BE_ASKED = client_meta({"elicitation": {"form": {}}}, traceparent="t")
CANNOT_BE_ASKED = client_meta({}, traceparent="t")


@asynccontextmanager
async def per_call_session(monkeypatch, modern: bool):
    monkeypatch.setattr(per_call, "streamable_http_client", lambda _url, http_client=None: server)
    async with per_call.mcp_proxy_client("http://upstream.test/mcp", mode=MODERN if modern else "legacy") as client:
        yield client.session


@asynccontextmanager
async def pooled_session(monkeypatch, modern: bool):
    monkeypatch.setattr(pooled, "streamable_http_client", lambda **_kwargs: server)
    monkeypatch.setattr(pooled, "_resolve_pinned_session_target", AsyncMock(return_value=MagicMock()))
    monkeypatch.setattr(pooled, "build_pinned_httpx_client_factory", lambda _target: None)
    monkeypatch.setattr(settings, "mcp_client_connect_mode", "auto" if modern else "legacy")
    request = pooled.SessionCreateRequest(
        url="http://upstream.test/mcp",
        transport_type=pooled.TransportType.STREAMABLE_HTTP,
        headers={},
        gateway_id="gw",
        downstream_session_id="downstream",
        httpx_client_factory=None,
        message_handler_factory=None,
        timeout_seconds=5,
    )
    session, lifecycle = await pooled._default_session_factory(request)
    try:
        yield session
    finally:
        lifecycle.shutdown_event.set()
        await lifecycle.owner_task


OPENERS = {"per-call": per_call_session, "pooled": pooled_session}


@pytest.fixture(params=sorted(OPENERS))
def upstream(request, monkeypatch):
    """Open an upstream session the way the gateway does: ``upstream(modern=...)``."""
    return lambda modern: OPENERS[request.param](monkeypatch, modern)


async def call(session, tool, arguments=None, meta=None, input_responses=None, request_state=None):
    return await _call_upstream_tool(session, tool, arguments or {}, input_schema={}, meta=meta, progress_callback=None, input_responses=input_responses, request_state=request_state)


async def seen_by_tool(session, meta):
    return json.loads((await call(session, "received", meta=meta)).content[0].text)


@pytest.mark.asyncio
async def test_a_client_that_can_be_asked_is_asked_and_its_answer_finishes_the_call(upstream):
    async with upstream(modern=True) as session:
        question = await call(session, "book", {"flight": "MH1"}, meta=CAN_BE_ASKED)
        assert isinstance(question, InputRequiredResult)
        ((key, request),) = question.input_requests.items()
        assert request.params.message == "Which seat?"
        answer = {key: ElicitResult(action="accept", content={"seat": "12A"})}
        done = await call(session, "book", {"flight": "MH1"}, meta=CAN_BE_ASKED, input_responses=answer, request_state=question.request_state)
    assert done.content[0].text == "booked:MH1:12A"


@pytest.mark.asyncio
async def test_a_client_that_cannot_be_asked_is_not_asked(upstream):
    async with upstream(modern=True) as session:
        with pytest.raises(MCPError, match="did not declare the form elicitation capability"):
            await call(session, "book", {"flight": "MH1"}, meta=CANNOT_BE_ASKED)
        with pytest.raises(MCPError, match="did not declare the form elicitation capability"):
            await call(session, "book", {"flight": "MH1"}, meta=None)


@pytest.mark.asyncio
async def test_calls_sharing_one_upstream_session_each_declare_their_own_client(upstream):
    async with upstream(modern=True) as session:
        asked, refused, asked_again = await asyncio.gather(
            call(session, "book", {"flight": "MH1"}, meta=CAN_BE_ASKED),
            call(session, "book", {"flight": "MH1"}, meta=CANNOT_BE_ASKED),
            call(session, "book", {"flight": "MH1"}, meta=CAN_BE_ASKED),
            return_exceptions=True,
        )
    assert isinstance(asked, InputRequiredResult)
    assert isinstance(refused, MCPError)
    assert isinstance(asked_again, InputRequiredResult)


@pytest.mark.asyncio
@pytest.mark.parametrize("declared, told", [({"form": {}, "url": {}}, ["form", "url"]), ({"url": {}}, ["url"]), ({"form": {}}, ["form"]), (None, None)])
async def test_a_modern_upstream_is_told_what_the_client_declared(upstream, declared, told):
    meta = client_meta({} if declared is None else {"elicitation": declared})
    async with upstream(modern=True) as session:
        seen = await seen_by_tool(session, meta)
    assert seen["elicitation"] == told
