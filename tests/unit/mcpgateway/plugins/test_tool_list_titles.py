# -*- coding: utf-8 -*-
"""Location: ./tests/unit/mcpgateway/plugins/test_tool_list_titles.py
Copyright contributors to the MCP-CONTEXT-FORGE project
SPDX-License-Identifier: Apache-2.0

A tool_list plugin may change a listed tool's title (never its name) for one listing.
"""

# Standard
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

# Third-Party
import pytest

# First-Party
from mcpgateway.main import _serialize_mcp_tool_definition
from mcpgateway.plugins import tool_list
from mcpgateway.plugins.tool_list import filter_listed_tools, ToolListPayload, ToolListResult
from mcpgateway.transports.streamablehttp_transport import _to_mcp_tool
from mcpgateway.utils.listed_titles import listed_titles


def _tool(tool_id, name, title=None, annotations=None):
    return SimpleNamespace(
        id=tool_id, name=name, original_name=name, gateway_id="g1", team_id="team1", title=title, description="d",
        input_schema={"type": "object", "properties": {}}, output_schema=None, annotations=annotations, extension_metadata=None,
    )


SEND = _tool("t1", "slack-send-message", title="Send message", annotations={"title": "Send message", "readOnlyHint": False})
FREE = _tool("t2", "falconer-find-free-time", annotations={"title": "Find free time", "readOnlyHint": True})
BARE = _tool("t3", "posthog-exec")


async def _list(monkeypatch, retitle):
    manager = MagicMock()
    manager.has_hooks_for.return_value = True

    async def invoke_hook(hook, payload, **_):
        tools = [item.model_copy(update={"title": retitle(item)}) for item in payload.tools]
        return ToolListResult(modified_payload=ToolListPayload(server_id=payload.server_id, tools=tools)), None

    manager.invoke_hook = AsyncMock(side_effect=invoke_hook)
    monkeypatch.setattr(tool_list, "get_plugin_manager", AsyncMock(return_value=manager))
    return await filter_listed_tools([SEND, FREE, BARE], server_id="s1", user_email="a@example.com"), manager


@pytest.mark.asyncio
async def test_plugin_sees_each_tools_own_title(monkeypatch):
    _, manager = await _list(monkeypatch, lambda item: item.title)
    seen = [item.title for item in manager.invoke_hook.call_args.kwargs["payload"].tools]
    assert seen == ["Send message", "Find free time", None]


@pytest.mark.asyncio
async def test_a_plugins_title_reaches_both_tool_lists_and_the_name_stays(monkeypatch):
    titles = {"t1": "Slack: Send message", "t2": "Falconer: Find free time", "t3": "PostHog: Exec"}
    tools, _ = await _list(monkeypatch, lambda item: titles[item.id])
    try:
        streamable = [_to_mcp_tool(tool) for tool in tools]
        rpc = [_serialize_mcp_tool_definition(tool) for tool in tools]
    finally:
        listed_titles(None)
    assert [(t.name, t.title) for t in streamable] == [("slack-send-message", "Slack: Send message"), ("falconer-find-free-time", "Falconer: Find free time"), ("posthog-exec", "PostHog: Exec")]
    assert [(t["name"], t["title"]) for t in rpc] == [(t.name, t.title) for t in streamable]
    assert streamable[0].annotations.title == "Slack: Send message" and rpc[1]["annotations"]["title"] == "Falconer: Find free time"
    assert rpc[2].get("annotations") is None, "a tool without annotations gets none"
    assert SEND.title == "Send message" and SEND.annotations["title"] == "Send message", "the stored tool is untouched"


@pytest.mark.asyncio
async def test_unchanged_titles_and_the_next_listing_keep_their_own(monkeypatch):
    tools, _ = await _list(monkeypatch, lambda item: item.title)
    assert _serialize_mcp_tool_definition(tools[0])["title"] == "Send message"
    await filter_listed_tools([], server_id="s1", user_email="a@example.com")  # a later listing resets the titles
    assert _to_mcp_tool(FREE).title is None and _to_mcp_tool(FREE).annotations.title == "Find free time"
