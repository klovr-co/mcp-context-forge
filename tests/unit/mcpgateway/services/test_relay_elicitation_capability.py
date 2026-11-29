# -*- coding: utf-8 -*-
"""An upstream call tells a modern upstream that the calling client can be asked for input.

A server built with the MCP SDK asks a form question only of a client that declared
the elicitation capability, and refuses the call otherwise. The gateway relays the
question (``InputRequiredResult``) to the client, so its upstream call declares what
that client declared. These tests call a real in-process SDK server.
"""

# Standard
import asyncio
from typing import Annotated

# Third-Party
from mcp import Client
from mcp.server.mcpserver import Context, Elicit, MCPServer, Resolve
from mcp.shared.exceptions import MCPError
from mcp_types import CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY, ElicitResult, InputRequiredResult, PROTOCOL_VERSION_META_KEY
from pydantic import BaseModel
import pytest

# First-Party
from mcpgateway.common.validators import relayed_client_capabilities
from mcpgateway.services.tool_service import _call_upstream_tool

server = MCPServer("airline")


class Seat(BaseModel):
    seat: str


def which_seat() -> Elicit[Seat]:
    return Elicit("Which seat?", Seat)


@server.tool()
def book(flight: str, seat: Annotated[Seat, Resolve(which_seat)]) -> str:
    """Book a flight; the seat is asked from the person."""
    return f"booked:{flight}:{seat.seat}"


@server.tool()
def seen(ctx: Context) -> str:
    """Report the elicitation capability the server was told the client has."""
    declared = ctx.client_capabilities.elicitation if ctx.client_capabilities else None
    return "none" if declared is None else ",".join(sorted(declared.model_dump(exclude_none=True)))


def client_meta(capabilities):
    return {PROTOCOL_VERSION_META_KEY: "2026-07-28", CLIENT_INFO_META_KEY: {"name": "claude-ai", "version": "1"}, CLIENT_CAPABILITIES_META_KEY: capabilities, "traceparent": "t"}


CAN_BE_ASKED = client_meta({"elicitation": {"form": {}}})
CANNOT_BE_ASKED = client_meta({})


async def book_through(session, meta, input_responses=None, request_state=None):
    return await _call_upstream_tool(
        session, "book", {"flight": "MH1"}, input_schema={}, meta=meta, progress_callback=None, input_responses=input_responses, request_state=request_state
    )


@pytest.mark.asyncio
async def test_a_client_that_can_be_asked_is_asked_and_its_answer_finishes_the_call():
    async with Client(server, mode="2026-07-28") as upstream:
        question = await book_through(upstream.session, CAN_BE_ASKED)
        assert isinstance(question, InputRequiredResult)
        (key, request), = question.input_requests.items()
        assert request.params.message == "Which seat?"
        answer = {key: ElicitResult(action="accept", content={"seat": "12A"})}
        done = await book_through(upstream.session, CAN_BE_ASKED, input_responses=answer, request_state=question.request_state)
        assert done.content[0].text == "booked:MH1:12A"


@pytest.mark.asyncio
async def test_a_client_that_cannot_be_asked_is_not_asked():
    async with Client(server, mode="2026-07-28") as upstream:
        with pytest.raises(MCPError, match="did not declare the form elicitation capability"):
            await book_through(upstream.session, CANNOT_BE_ASKED)
        with pytest.raises(MCPError, match="did not declare the form elicitation capability"):
            await book_through(upstream.session, None)


@pytest.mark.asyncio
async def test_calls_sharing_one_upstream_session_each_declare_their_own_client():
    async with Client(server, mode="2026-07-28") as upstream:
        asked, refused, asked_again = await asyncio.gather(
            book_through(upstream.session, CAN_BE_ASKED),
            book_through(upstream.session, CANNOT_BE_ASKED),
            book_through(upstream.session, CAN_BE_ASKED),
            return_exceptions=True,
        )
        assert isinstance(asked, InputRequiredResult)
        assert isinstance(refused, MCPError)
        assert isinstance(asked_again, InputRequiredResult)
        with pytest.raises(MCPError):
            await book_through(upstream.session, CANNOT_BE_ASKED)


@pytest.mark.asyncio
async def test_a_handshake_era_upstream_is_told_nothing_new():
    async with Client(server, mode="legacy") as upstream:
        with pytest.raises(MCPError, match="did not declare the form elicitation capability"):
            await book_through(upstream.session, CAN_BE_ASKED)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "declared, told",
    [({"form": {}, "url": {}}, "form,url"), ({"url": {}}, "url"), ({"form": {}}, "form"), (None, "none"), ({"form": "yes"}, "none"), ("yes", "none")],
)
async def test_the_upstream_is_told_what_the_client_declared_and_nothing_malformed(declared, told):
    meta = client_meta({} if declared is None else {"elicitation": declared, "roots": {"listChanged": True}})
    async with Client(server, mode="2026-07-28") as upstream:
        result = await _call_upstream_tool(upstream.session, "seen", {}, input_schema={}, meta=meta, progress_callback=None, input_responses=None, request_state=None)
        assert result.content[0].text == told


def test_only_elicitation_is_relayed():
    declared = {"elicitation": {"form": {}, "url": {}}, "roots": {"listChanged": True}, "sampling": {}}
    assert relayed_client_capabilities({CLIENT_CAPABILITIES_META_KEY: declared}) == {"elicitation": {"form": {}, "url": {}}}
    assert relayed_client_capabilities({CLIENT_CAPABILITIES_META_KEY: {"elicitation": None}}) == {}
    assert relayed_client_capabilities({"traceparent": "t"}) == {}
