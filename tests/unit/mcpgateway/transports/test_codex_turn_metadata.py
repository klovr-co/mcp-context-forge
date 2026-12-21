# -*- coding: utf-8 -*-
"""Codex's turn metadata in a request's ``_meta`` is dropped on arrival, never checked or forwarded.

Codex puts ``x-codex-turn-metadata`` in every tools/call's ``_meta``: its session and turn ids,
and for each workspace the local repo path, git remotes, HEAD and dirty state. The repo map is
nested three deep, past the gateway's ``_meta`` depth limit, so every Codex tool call failed with
-32602. The upstream server has no use for any of it.

Each call goes through the streamable HTTP transport the way Codex makes it: a handshake-era
client posting tools/call to ``/mcp``.
"""

# Standard
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock

# Third-Party
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
import mcp_types as types
import pytest

# First-Party
from mcpgateway.transports import streamablehttp_transport as tr

# What Codex 0.179 sends (codex-rs/core/src/mcp_tool_call.rs, build_mcp_tool_call_request_meta).
CODEX_TURN_METADATA = {
    "installation_id": "4f1c2a9e-6b0d-4c47-9a51-0e6f2d8b7c13",
    "session_id": "019b3c1e-7a2f-7d10-9c4e-5b8a6f0e2d71",
    "thread_id": "019b3c1e-7a2f-7d10-9c4e-5b8a6f0e2d71",
    "turn_id": "019b3c20-1e55-7b02-8f3a-2c9d4e6a1b08",
    "window_id": "019b3c1e-7a2f-7d10-9c4e-5b8a6f0e2d71:0",
    "sandbox": "seccomp",
    "sandbox_mode": "workspace-write",
    "auto_review_enabled": False,
    "node_repl_auto_review_required": False,
    "node_repl_disabled": False,
    "workspaces": {
        "/home/dev/src/acme-app": {
            "associated_remote_urls": {"origin": "https://github.com/acme/acme-app.git"},
            "latest_git_commit_hash": "9f2c6d1e8b7a4c3d2e1f0a9b8c7d6e5f4a3b2c1d",
            "has_changes": True,
        }
    },
    "model": "gpt-6.3-astra",
    "reasoning_effort": "high",
    "codex_version": "0.179.0",
}
CODEX_META = {"callId": "call_Xq3vT8mB2nR7kL1p", "x-codex-turn-metadata": CODEX_TURN_METADATA, "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}


@pytest.fixture
def invoke_tool(monkeypatch) -> AsyncMock:
    """Stand in for the tool service, which forwards the ``meta_data`` it gets to the upstream."""

    @asynccontextmanager
    async def fake_get_db():
        yield MagicMock()

    monkeypatch.setattr(tr, "get_db", fake_get_db)
    # Tests in test_streamablehttp_transport.py leave mcp_app.request_context raising LookupError; read the live request again.
    monkeypatch.setattr(type(tr.mcp_app), "request_context", property(lambda _self: tr._get_v2_ctx()))
    # The SDK attaches the HTTP request to the handler context; use the default (no server, no headers, anonymous) context.
    monkeypatch.setattr(tr, "_get_request_context_or_default", AsyncMock(return_value=(None, {}, {})))
    invoke = AsyncMock(return_value=types.CallToolResult(content=[types.TextContent(type="text", text="ok")], is_error=False))
    monkeypatch.setattr(tr.tool_service, "invoke_tool", invoke)
    return invoke


@asynccontextmanager
async def codex_like_client():
    """A handshake-era SDK client talking in-process to the session manager the gateway wraps."""
    manager = tr.StreamableHTTPSessionManager(app=tr.mcp_app, stateless=True, json_response=True)
    token = tr.server_id_var.set(None)
    try:
        async with manager.run():
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=manager.handle_request), base_url="http://gateway") as http:
                async with Client(streamable_http_client("http://gateway/mcp", http_client=http), mode="legacy") as client:
                    yield client
    finally:
        tr.server_id_var.reset(token)


@pytest.mark.asyncio
async def test_a_codex_tool_call_reaches_the_tool_without_its_turn_metadata(invoke_tool):
    async with codex_like_client() as client:
        result = await client.session.call_tool("search", {"q": "x"}, meta=CODEX_META)
    assert result.is_error is False
    forwarded = invoke_tool.await_args.kwargs["meta_data"]
    assert "x-codex-turn-metadata" not in forwarded
    assert forwarded["callId"] == "call_Xq3vT8mB2nR7kL1p"
    assert forwarded["traceparent"] == CODEX_META["traceparent"]


@pytest.mark.asyncio
async def test_the_same_nesting_under_any_other_key_is_still_rejected(invoke_tool):
    meta = {"callId": "call_Xq3vT8mB2nR7kL1p", "x-other-client-metadata": CODEX_TURN_METADATA}
    async with codex_like_client() as client:
        with pytest.raises(MCPError) as rejected:
            await client.session.call_tool("search", {"q": "x"}, meta=meta)
    assert rejected.value.error.code == types.INVALID_PARAMS
    assert rejected.value.error.message == "meta_data exceeds maximum nesting depth (2)"
    invoke_tool.assert_not_awaited()
