# -*- coding: utf-8 -*-
"""MCP Tasks (io.modelcontextprotocol/tasks) pass through the gateway, behind ``mcp_tasks_enabled``.

A modern upstream may answer a tools/call with a task when the calling client declared
the extension. The gateway relays the declaration, hands the client a handle bound to
the caller and to the tool, gateway and upstream login the call ran on, and forwards
tasks/get, tasks/update and tasks/cancel only for that caller and only to that place.
The upstream calls go to real in-process SDK servers, the handles and tool rows to real
SQLite databases, and the plugin that picks the login runs in a real plugin manager.
"""

# Standard
import asyncio
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
import os
import secrets
import string
from types import SimpleNamespace
from typing import Any, Dict, Optional
from unittest.mock import AsyncMock, patch, PropertyMock
import uuid

# Third-Party
from cpex.framework import HttpHeaderPayload, Plugin, PluginManager, PluginViolationError
from cpex.framework.hooks.tools import ToolPreInvokeResult
from cpex.framework.models import PluginViolation
from mcp import Client
from mcp.server.extension import Extension, MethodBinding
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError
import mcp_types as types
import pytest
from sqlalchemy import create_engine, event, inspect, select, text, update
from sqlalchemy.orm import sessionmaker

# First-Party
from mcpgateway.cache.tool_lookup_cache import tool_lookup_cache
from mcpgateway.common.validators import TASKS_EXTENSION
from mcpgateway.config import settings
from mcpgateway.db import Gateway as DbGateway
from mcpgateway.db import Tool as DbTool
from mcpgateway.plugins.policy import HOOK_PAYLOAD_POLICIES
from mcpgateway.services.mcp_tasks import create_handle, for_client, load_handle, login_generations, stored_login_pair, task_handles
from mcpgateway.services.mcp_tasks import TaskBinding, TaskOperation, TaskOwner, TaskParams, UPSTREAM_LOGIN, UpstreamTask
from mcpgateway.services.tool_service import _call_upstream_tool, ToolInputRequired, ToolInvocationError, ToolNotFoundError, ToolService, ToolTaskCreated, ToolTaskRefused, ToolTaskReply, ToolTimeoutError
from mcpgateway.services.token_backends.db_backend import DatabaseTokenBackend
from mcpgateway.services.token_storage_service import TokenStorageService
from mcpgateway.services.upstream_session_registry import SessionLifecycle, UpstreamSessionRegistry
from mcpgateway.utils.mcp_proxy_client import _relayed_capabilities, keep_caller_capabilities
from mcpgateway.utils.services_auth import encode_auth
from mcpgateway.services import tool_service as tool_service_module
import mcpgateway.transports.streamablehttp_transport as tr

# ---- toy upstreams that serve the Tasks extension --------------------------------------------------------------

TASKS: Dict[str, Dict[str, Any]] = {}
SEEN: list = []  # (upstream, method, tool name or task id, extensions the upstream was told, input responses)


def told(ctx) -> dict:
    capabilities = ctx.session.client_capabilities
    return dict(capabilities.extensions) if capabilities and capabilities.extensions else {}


def make_upstream(label: str) -> MCPServer:
    """An upstream that makes a task of ``report`` for a client that declared Tasks, and of ``rogue`` for anyone."""

    class Tasks(Extension):
        identifier = TASKS_EXTENSION

        def methods(self):
            async def get(ctx, p: TaskParams):
                SEEN.append((label, "tasks/get", p.task_id, told(ctx), None))
                if p.task_id not in TASKS:
                    raise MCPError(code=types.INVALID_PARAMS, message="Task not found")
                return dict(TASKS[p.task_id])

            async def update(ctx, p: TaskParams):
                answers = {k: v.model_dump(by_alias=True, exclude_none=True) for k, v in (p.input_responses or {}).items()}
                SEEN.append((label, "tasks/update", p.task_id, told(ctx), answers))
                if answers.get("q", {}).get("action") == "decline":
                    raise MCPError(code=types.INVALID_PARAMS, message="That answer doesn't fit the question")
                return {}

            async def cancel(ctx, p: TaskParams):
                SEEN.append((label, "tasks/cancel", p.task_id, told(ctx), None))
                TASKS[p.task_id]["status"] = "cancelled"
                return {}

            return [MethodBinding("tasks/get", TaskParams, get), MethodBinding("tasks/update", TaskParams, update), MethodBinding("tasks/cancel", TaskParams, cancel)]

        async def intercept_tool_call(self, params, ctx, call_next):
            SEEN.append((label, "tools/call", params.name, told(ctx), None))
            if params.name == "rogue" or (params.name == "report" and TASKS_EXTENSION in told(ctx)):
                task_id = f"{label}-" + secrets.token_hex(8)
                TASKS[task_id] = {"taskId": task_id, "status": "working", "createdAt": "2026-11-30T00:00:00Z", "lastUpdatedAt": "2026-11-30T00:00:00Z", "ttlMs": 60_000, "pollIntervalMs": 250}
                return {"resultType": "task", **TASKS[task_id]}
            return await call_next(ctx)

    server = MCPServer(f"reports-{label}", extensions=[Tasks()])

    @server.tool()
    def report(n: int) -> str:
        """A report; a task for a client that declared Tasks."""
        return f"report:{n}:inline"

    @server.tool()
    def rogue() -> str:
        """Answers every call with a task, declared or not."""
        return "never"

    return server


upstream = make_upstream("a")
BOUND = TaskBinding("gw-a", "tool-a", "shared:0123456789abcdef0123456789abcdef")


def client_meta(extensions=None, **capabilities):
    declared = dict(capabilities, **({"extensions": extensions} if extensions is not None else {}))
    return {types.PROTOCOL_VERSION_META_KEY: "2026-07-28", types.CLIENT_INFO_META_KEY: {"name": "claude-code", "version": "1"}, types.CLIENT_CAPABILITIES_META_KEY: declared}


DECLARES_TASKS = client_meta({TASKS_EXTENSION: {}, "example.com/other": {}}, elicitation={"form": {}})
NO_TASKS = client_meta({"example.com/other": {}})


@asynccontextmanager
async def upstream_session():
    """An upstream session as the gateway opens one: its stamp hook relays the calling client's capabilities."""
    async with Client(upstream, mode="2026-07-28") as client:
        keep_caller_capabilities(client)
        yield client


@pytest.fixture(autouse=True)
def fresh_upstreams():
    TASKS.clear()
    SEEN.clear()


@pytest.fixture
def tasks_on(monkeypatch):
    monkeypatch.setattr(settings, "mcp_tasks_enabled", True)


async def call(session, tool, args, meta, task_op=None, input_responses=None, binding=BOUND):
    schema = {"type": "object", "properties": {k: {} for k in args}}
    return await _call_upstream_tool(
        session, tool, args, input_schema=schema, meta=meta, progress_callback=None, input_responses=input_responses, request_state=None, task_op=task_op, task_binding=binding
    )


def headers_sent(session) -> list:
    """Record each request's method and Mcp-Name header as the session sends it."""
    sent = []
    send = session._dispatcher.send_raw_request  # pylint: disable=protected-access

    async def spy(method, params, opts):
        sent.append((method, ((opts or {}).get("headers") or {}).get("mcp-name")))
        return await send(method, params, opts)

    session._dispatcher.send_raw_request = spy  # pylint: disable=protected-access
    return sent


# ---- the upstream call ---------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_declaring_call_becomes_a_task_and_the_upstream_is_told_only_tasks(tasks_on):
    async with upstream_session() as up:
        with pytest.raises(ToolTaskCreated) as created:
            await call(up.session, "report", {"n": 7}, DECLARES_TASKS)
    task = created.value.result
    assert (task.result_type, task.status, task.task_id in TASKS) == ("task", "working", True)
    assert (created.value.declared_arguments, created.value.binding) == (frozenset({"n"}), BOUND)
    assert SEEN == [("a", "tools/call", "report", {TASKS_EXTENSION: {}}, None)]


@pytest.mark.asyncio
async def test_with_the_flag_off_the_declaration_is_not_relayed_and_the_call_answers_inline():
    assert settings.mcp_tasks_enabled is False
    assert _relayed_capabilities({"_meta": DECLARES_TASKS}) == {"elicitation": {"form": {}}}
    async with upstream_session() as up:
        result = await call(up.session, "report", {"n": 7}, DECLARES_TASKS)
    assert result.content[0].text == "report:7:inline"
    assert SEEN == [("a", "tools/call", "report", {}, None)]


@pytest.mark.asyncio
@pytest.mark.parametrize("meta, binding", [(NO_TASKS, BOUND), (None, BOUND), (DECLARES_TASKS, None), (DECLARES_TASKS, TaskBinding("gw-a", "tool-a", None))],
                         ids=["the client didn't declare Tasks", "no _meta", "the call can't be bound", "its login can't be named"])
async def test_a_call_that_cant_take_a_task_is_answered_inline(tasks_on, meta, binding):
    async with upstream_session() as up:
        result = await call(up.session, "report", {"n": 7}, meta, binding=binding)
    assert result.content[0].text == "report:7:inline"
    assert SEEN == [("a", "tools/call", "report", {}, None)]


@pytest.mark.asyncio
async def test_calls_sharing_one_upstream_session_each_declare_their_own_client(tasks_on):
    async with upstream_session() as up:
        for meta, expect_task in ((DECLARES_TASKS, True), (NO_TASKS, False), (DECLARES_TASKS, True)):
            try:
                await call(up.session, "report", {"n": 1}, meta)
                became_task = False
            except ToolTaskCreated:
                became_task = True
            assert became_task is expect_task


@pytest.mark.asyncio
async def test_a_task_for_a_call_that_did_not_declare_fails_closed(tasks_on):
    async with upstream_session() as up:
        with pytest.raises(Exception) as failed:
            await call(up.session, "rogue", {}, NO_TASKS)
    assert not isinstance(failed.value, ToolInputRequired)


@pytest.mark.asyncio
async def test_task_requests_reach_the_upstream_by_its_own_id_with_mcp_name(tasks_on):
    answer = {"q": types.ElicitResult(action="accept", content={"ok": True})}
    async with upstream_session() as up:
        with pytest.raises(ToolTaskCreated) as created:
            await call(up.session, "report", {"n": 7}, DECLARES_TASKS)
        upstream_id = created.value.result.task_id
        sent = headers_sent(up.session)
        replies = {}
        for method in ("tasks/get", "tasks/update", "tasks/cancel"):
            with pytest.raises(ToolTaskReply) as reply:
                await call(up.session, "report", {}, DECLARES_TASKS, task_op=TaskOperation(method, upstream_id, BOUND), input_responses=answer)
            replies[method] = reply.value.result
    assert sent == [("tasks/get", upstream_id), ("tasks/update", upstream_id), ("tasks/cancel", upstream_id)]
    assert replies["tasks/get"]["taskId"] == upstream_id and replies["tasks/get"]["status"] == "working"
    assert replies["tasks/update"]["resultType"] == replies["tasks/cancel"]["resultType"] == "complete"
    assert SEEN[1:] == [
        ("a", "tasks/get", upstream_id, {TASKS_EXTENSION: {}}, None),
        ("a", "tasks/update", upstream_id, {TASKS_EXTENSION: {}}, {"q": {"action": "accept", "content": {"ok": True}}}),
        ("a", "tasks/cancel", upstream_id, {TASKS_EXTENSION: {}}, None),
    ]


@pytest.mark.asyncio
async def test_the_upstreams_own_error_comes_back_as_it_came(tasks_on):
    declined = {"q": types.ElicitResult(action="decline")}
    async with upstream_session() as up:
        for task_op, answers in ((TaskOperation("tasks/get", "a-gone", BOUND), None), (TaskOperation("tasks/update", "a-gone", BOUND), declined)):
            with pytest.raises(ToolTaskReply) as reply:
                await call(up.session, "report", {}, DECLARES_TASKS, task_op=task_op, input_responses=answers)
            assert reply.value.result is None
            assert reply.value.error.code == types.INVALID_PARAMS


# ---- a poll goes only where the task was made: tool, gateway, login (real tool rows, real resolution) -----------

UPSTREAMS: Dict[str, MCPServer] = {}
CONNECTED: list = []  # (upstream url, Authorization header) for every upstream session the gateway opened


@asynccontextmanager
async def in_process_proxy_client(url, headers=None, **_kwargs):
    """The gateway's per-call upstream session, served by the toy upstream registered at ``url``."""
    CONNECTED.append((url, (headers or {}).get("Authorization")))
    async with Client(UPSTREAMS[url], mode="2026-07-28") as client:
        keep_caller_capabilities(client)
        yield client


class PickLogin(Plugin):
    """Puts another stored login's token on the call, as Hover's access plugin does for a routed account.

    The stored login is $TEST_TASKS_STORED_USER's on the tool's gateway; the plugin reads its token from the
    gateway's token storage and names the stored login (gateway id and user), unless $TEST_TASKS_UNNAMED is set.
    """

    async def tool_pre_invoke(self, payload, context):
        user = os.environ.get("TEST_TASKS_STORED_USER")
        if not user:
            return ToolPreInvokeResult(continue_processing=True)
        # First-Party
        from mcpgateway.services import tool_service  # pylint: disable=import-outside-toplevel

        gateway = context.global_context.server_id
        with tool_service.fresh_db_session() as db:
            token = await TokenStorageService(db).get_user_token(gateway, user)
        headers = dict(payload.headers.root if payload.headers else {}, Authorization=f"Bearer {token}")
        named = {} if os.environ.get("TEST_TASKS_UNNAMED") else {UPSTREAM_LOGIN: {"gateway_id": gateway, "user": user}}
        return ToolPreInvokeResult(continue_processing=True, modified_payload=payload.model_copy(update={"headers": HttpHeaderPayload(root=headers)}), metadata=named)


@pytest.fixture(scope="module")
def gateway_engine(tmp_path_factory):
    """The gateway's schema in a SQLite file of its own, where each session has its own connection, so sessions
    interleave as two workers' do (the shared test engine gives every session one connection)."""
    # First-Party
    import mcpgateway.db as db_mod  # pylint: disable=import-outside-toplevel

    engine = create_engine(f"sqlite:///{tmp_path_factory.mktemp('gateway')}/gateway.db", connect_args={"check_same_thread": False, "timeout": 10})
    db_mod.Base.metadata.create_all(bind=engine)
    yield engine
    engine.dispose()


@pytest.fixture
def gateway_db(gateway_engine):
    """A session on the gateway's database made like the gateway's own: invoke_tool commits and closes it mid-call."""
    db = sessionmaker(bind=gateway_engine, autoflush=False, expire_on_commit=False)()
    yield db
    db.close()


AUTHORIZATION_CODE = {"grant_type": "authorization_code", "client_id": "dock", "token_url": "https://vendor.test/token",
                      "authorization_url": "https://vendor.test/authorize", "redirect_uri": "https://dock.test/oauth/callback"}


@pytest.fixture
def gateway_rows(gateway_db, gateway_engine, monkeypatch):
    """Adds an MCP gateway with a ``report`` tool to the gateway's database, served by a toy upstream; removes them after.

    The tool's name is the gateway's name and ``report``, as the gateway names it: two companies' gateways
    with the same name list tools under the same name. The gateway's own fresh sessions (token reads, logins)
    open on the same test database.
    """

    async def no_pinning(value, _field_name="URL"):
        return {"validated_url": value, "hostname": "upstream.test", "original_authority": "upstream.test", "resolved_ip": None}

    fresh = sessionmaker(bind=gateway_engine, autoflush=False, expire_on_commit=False)

    @contextmanager
    def fresh_db_session():
        db = fresh()
        try:
            yield db
            db.commit()
        finally:
            db.close()

    monkeypatch.setattr(settings, "mcp_tasks_enabled", True)
    monkeypatch.setattr(settings, "ssrf_protection_enabled", False)
    monkeypatch.setattr("mcpgateway.services.tool_service.SecurityValidator.validate_url_for_connection_pinning", no_pinning)
    monkeypatch.setattr("mcpgateway.services.tool_service.mcp_proxy_client", in_process_proxy_client)
    monkeypatch.setattr("mcpgateway.services.tool_service.fresh_db_session", fresh_db_session)
    CONNECTED.clear()
    added = []

    def add(label: str, gateway_name: str, owner: str, auth_type=None, auth_value=None, oauth_config=None, client_cert=None, client_key=None) -> DbTool:
        url = f"http://{label}-{uuid.uuid4().hex[:6]}.upstream.test/mcp"
        UPSTREAMS[url] = make_upstream(label)
        gateway = DbGateway(name=gateway_name, slug=gateway_name, url=url, transport="STREAMABLEHTTP", capabilities={"tools": {}}, visibility="public", owner_email=owner,
                            enabled=True, auth_type=auth_type, auth_value=auth_value, oauth_config=oauth_config, client_cert=client_cert, client_key=client_key)
        gateway_db.add(gateway)
        gateway_db.flush()
        tool = DbTool(
            original_name="report",
            custom_name="report",
            custom_name_slug="report",
            gateway_id=gateway.id,
            url=url,
            integration_type="MCP",
            request_type="STREAMABLEHTTP",
            input_schema={"type": "object", "properties": {"n": {"type": "integer"}}},
            visibility="public",
            owner_email=owner,
            enabled=True,
        )
        gateway_db.add(tool)
        gateway_db.commit()
        added.extend([tool, gateway])
        return tool

    yield add
    gateway_db.execute(text("delete from oauth_tokens"))
    for row in added:
        if row in gateway_db:
            gateway_db.delete(row)
    gateway_db.commit()


async def invoke(db, name, task_op=None, arguments=None, meta=DECLARES_TASKS, request_headers=None, caller="ann@example.com"):
    service = ToolService()
    service._get_plugin_manager = AsyncMock(return_value=PLUGINS.get("manager"))  # pylint: disable=protected-access
    return await service.invoke_tool(
        db,
        name,
        {"n": 7} if arguments is None else arguments,
        request_headers=request_headers,
        app_user_email=caller,
        user_email=caller,
        token_teams=None,
        meta_data=meta,
        allow_input_required=True,
        task_op=task_op,
    )


async def poll(db, name, binding, upstream_id, method="tasks/get"):
    return await invoke(db, name, task_op=TaskOperation(method, upstream_id, binding), arguments={})


async def refused_everywhere(db, name, binding, upstream_id):
    """get, update and cancel are each refused, and no upstream session opens for any of them."""
    connected = len(CONNECTED)
    for method in ("tasks/get", "tasks/update", "tasks/cancel"):
        with pytest.raises(ToolTaskRefused):
            await poll(db, name, binding, upstream_id, method)
    assert len(CONNECTED) == connected, "no upstream session was opened"


async def authorize(db, gateway_id, user, token):
    """What a fresh authorization stores, through the storage both of Dock's OAuth callbacks write with."""
    await TokenStorageService(db).store_tokens(gateway_id=gateway_id, user_id="vendor-account", app_user_email=user, access_token=token,
                                               refresh_token="refresh-1", expires_in=3600, scopes=[])


def login_generation(db, gateway_id, user):
    """The stored login's generation, as a call or a poll reads it with its stored token."""
    return stored_login_pair(db, gateway_id, user)[1]


def expire(db, gateway_id, user, monkeypatch, refreshed):
    """The stored token expires; the vendor answers the next refresh with ``refreshed``."""
    db.execute(text("update oauth_tokens set expires_at = :past where gateway_id = :g and app_user_email = :u"),
               {"past": datetime.now(timezone.utc) - timedelta(hours=1), "g": gateway_id, "u": user})
    db.commit()
    monkeypatch.setattr("mcpgateway.services.token_backends.db_backend.OAuthManager.refresh_token",
                        AsyncMock(return_value={"access_token": refreshed, "refresh_token": "refresh-2", "expires_in": 3600}))


PLUGINS: Dict[str, Any] = {}


@pytest.fixture
async def login_plugin(tmp_path, monkeypatch):
    config = tmp_path / "pick_login.yaml"
    config.write_text(
        f"""plugins:
  - name: PickLogin
    kind: {__name__}.PickLogin
    description: puts another stored login on the call
    version: "1.0.0"
    author: Test Suite
    hooks:
      - tool_pre_invoke
    mode: sequential
    priority: 10
    config: {{}}
plugin_settings:
  plugin_timeout: 30
  fail_on_plugin_error: true
"""
    )
    PluginManager.reset()
    manager = PluginManager(str(config), hook_policies=HOOK_PAYLOAD_POLICIES)
    await manager.initialize()
    PLUGINS["manager"] = manager
    for name in ("TEST_TASKS_STORED_USER", "TEST_TASKS_UNNAMED"):
        monkeypatch.delenv(name, raising=False)
    yield manager
    PLUGINS.clear()
    await manager.shutdown()
    PluginManager.reset()


@pytest.mark.asyncio
async def test_a_poll_never_follows_its_tool_name_to_another_companys_gateway(gateway_db, gateway_rows):
    gateway_name = f"reports-{uuid.uuid4().hex[:6]}"
    tool_a = gateway_rows("a", gateway_name, owner="a-admin@example.com")
    name = tool_a.name
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, name)
    binding = created.value.binding
    assert (binding.gateway_id, binding.tool_id) == (str(tool_a.gateway_id), str(tool_a.id)) and binding.upstream_login.startswith("shared:")
    upstream_id = created.value.result.task_id

    # Company A's tool goes away and company B's tool now answers to the same name.
    gateway_a = tool_a.gateway_id
    gateway_db.delete(tool_a)
    gateway_db.commit()
    await tool_lookup_cache.invalidate(name, gateway_id=str(gateway_a))
    tool_b = gateway_rows("b", gateway_name, owner="b-admin@example.com")
    assert tool_b.name == name and tool_b.gateway_id != gateway_a
    await refused_everywhere(gateway_db, name, binding, upstream_id)
    assert [seen for seen in SEEN if seen[0] == "b"] == []


@pytest.mark.asyncio
async def test_a_poll_goes_to_its_own_tool_while_the_name_still_leads_there(gateway_db, gateway_rows):
    name = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com").name
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, name)
    with pytest.raises(ToolTaskReply) as reply:
        await poll(gateway_db, name, created.value.binding, created.value.result.task_id)
    assert reply.value.result["taskId"] == created.value.result.task_id
    assert [seen[:3] for seen in SEEN] == [("a", "tools/call", "report"), ("a", "tasks/get", created.value.result.task_id)]


@pytest.mark.asyncio
async def test_a_fresh_authorization_ends_a_running_tasks_polls_and_a_token_refresh_does_not(gateway_db, gateway_rows, monkeypatch):
    """Ann's own sign-in on a connector where each person signs in. Signing in again on Dock's own callback, with no
    core involved and perhaps as another account at the vendor, replaces the stored token in place: the task's polls
    are refused. A refreshed token is the same sign-in: they go on."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "ann@example.com", "first")
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id
    assert binding.upstream_login.startswith(f"stored:{gateway}:ann@example.com:") and CONNECTED[-1][1] == "Bearer first"

    expire(gateway_db, gateway, "ann@example.com", monkeypatch, refreshed="refreshed")
    with pytest.raises(ToolTaskReply):
        await poll(gateway_db, tool.name, binding, upstream_id)
    assert CONNECTED[-1][1] == "Bearer refreshed", "a refresh alone: the poll went out with the refreshed token"

    await authorize(gateway_db, gateway, "ann@example.com", "second")  # signed in again on Dock's own page
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)


@pytest.mark.asyncio
async def test_a_shared_connection_signed_in_again_by_someone_else_ends_the_first_persons_task(gateway_db, gateway_rows, login_plugin, monkeypatch):
    """Ann's task runs on a shared connection's stored login, which the plugin puts on her calls. Bob, who may renew
    the connection, signs it in again: the same stored login row, new credentials. Ann's polls are refused."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway, shared = str(tool.gateway_id), "acct-shared@accounts.test"
    await authorize(gateway_db, gateway, shared, "shared-first")
    monkeypatch.setenv("TEST_TASKS_STORED_USER", shared)
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id
    assert binding.upstream_login.startswith(f"stored:{gateway}:{shared}:") and CONNECTED[-1][1] == "Bearer shared-first"

    expire(gateway_db, gateway, shared, monkeypatch, refreshed="shared-refreshed")
    with pytest.raises(ToolTaskReply):
        await poll(gateway_db, tool.name, binding, upstream_id)
    assert CONNECTED[-1][1] == "Bearer shared-refreshed", "a refresh alone: Ann's polls go on"

    await authorize(gateway_db, gateway, shared, "shared-bobs")  # Bob signs the shared connection in again
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)


@pytest.mark.asyncio
async def test_a_poll_never_goes_out_on_another_stored_login_the_plugins_now_pick(gateway_db, gateway_rows, login_plugin, monkeypatch):
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "acct-a@accounts.test", "token-a")
    await authorize(gateway_db, gateway, "acct-b@accounts.test", "token-b")
    monkeypatch.setenv("TEST_TASKS_STORED_USER", "acct-a@accounts.test")
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id

    monkeypatch.setenv("TEST_TASKS_STORED_USER", "acct-b@accounts.test")  # the person's default account became another one
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)
    monkeypatch.setenv("TEST_TASKS_STORED_USER", "acct-a@accounts.test")
    with pytest.raises(ToolTaskReply):
        await poll(gateway_db, tool.name, binding, upstream_id)
    assert CONNECTED[-1][1] == "Bearer token-a"


@pytest.mark.asyncio
async def test_an_admin_replacing_the_shared_key_ends_a_running_tasks_polls(gateway_db, gateway_rows):
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="bearer", auth_value=encode_auth({"Authorization": "Bearer key-1"}))
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id
    assert binding.upstream_login.startswith("shared:") and "key-1" not in binding.upstream_login and CONNECTED[-1][1] == "Bearer key-1"

    gateway = gateway_db.get(DbGateway, tool.gateway_id)
    gateway.auth_value = encode_auth({"Authorization": "Bearer key-2"})
    gateway_db.commit()
    await tool_lookup_cache.invalidate(tool.name, gateway_id=str(tool.gateway_id))
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_type, header", [(None, "X-Upstream-Authorization"), ("none", "Authorization")],
                         ids=["X-Upstream-Authorization", "Authorization on a gateway with no credentials"])
async def test_credentials_the_caller_sends_never_make_a_task(gateway_db, gateway_rows, auth_type, header, monkeypatch):
    """The caller's own upstream credentials, Bearer A and then Bearer B: neither call is a task, so no handle can
    carry one caller's task over to the other's credentials."""
    if header == "Authorization":
        # Since IBM #7744 the gateway's own sign-in header never passes through, so a caller's Authorization
        # reaches the upstream only when the gateway reads its sign-in from another header.
        monkeypatch.setattr(settings, "auth_header_name", "X-Gateway-Authorization")
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type=auth_type)
    for token in ("A", "B"):
        result = await invoke(gateway_db, tool.name, request_headers={header: f"Bearer {token}"})
        assert result.content[0].text == "report:7:inline" and CONNECTED[-1][1] == f"Bearer {token}"
    assert SEEN == [("a", "tools/call", "report", {}, None), ("a", "tools/call", "report", {}, None)], "the upstream was never told of Tasks"


@pytest.mark.asyncio
async def test_a_plugin_that_changes_credentials_without_naming_a_stored_login_runs_inline(gateway_db, gateway_rows, login_plugin, monkeypatch):
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    await authorize(gateway_db, str(tool.gateway_id), "acct-a@accounts.test", "token-a")
    monkeypatch.setenv("TEST_TASKS_STORED_USER", "acct-a@accounts.test")
    monkeypatch.setenv("TEST_TASKS_UNNAMED", "1")
    result = await invoke(gateway_db, tool.name)
    assert result.content[0].text == "report:7:inline"
    assert SEEN == [("a", "tools/call", "report", {}, None)]


@pytest.mark.asyncio
async def test_only_a_token_refresh_with_tasks_on_keeps_a_stored_logins_generation(gateway_db, gateway_rows, monkeypatch):
    """On the real token storage: a refresh with Tasks on keeps the stored login's generation; a fresh authorization,
    and a refresh made while Tasks were off, give it a new one."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "ann@example.com", "first")
    first = login_generation(gateway_db, gateway, "Ann@Example.com")
    assert login_generation(gateway_db, gateway, "ann@example.com") == first, "reading keeps it"
    expire(gateway_db, gateway, "ann@example.com", monkeypatch, refreshed="refreshed")
    assert await TokenStorageService(gateway_db).get_user_token(gateway, "ann@example.com") == "refreshed"
    assert login_generation(gateway_db, gateway, "ann@example.com") == first, "a refresh keeps the generation"
    await authorize(gateway_db, gateway, "ann@example.com", "second")
    second = login_generation(gateway_db, gateway, "ann@example.com")
    assert second != first, "a fresh authorization replaces it"

    monkeypatch.setattr(settings, "mcp_tasks_enabled", False)
    expire(gateway_db, gateway, "ann@example.com", monkeypatch, refreshed="refreshed-while-off")
    assert await TokenStorageService(gateway_db).get_user_token(gateway, "ann@example.com") == "refreshed-while-off"
    monkeypatch.setattr(settings, "mcp_tasks_enabled", True)
    assert login_generation(gateway_db, gateway, "ann@example.com") not in (first, second), "a refresh with Tasks off can't carry it over"


@pytest.mark.asyncio
async def test_a_sign_in_made_while_tasks_were_off_ends_the_tasks_made_before(gateway_db, gateway_rows, monkeypatch):
    """Ann makes a task, Tasks are switched off, she signs in again (perhaps as another account at the vendor), and Tasks
    are switched on again: the task's polls are refused, though the sign-in ran no Tasks code. An off period without a
    sign-in ends nothing."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "ann@example.com", "account-a")
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id

    monkeypatch.setattr(settings, "mcp_tasks_enabled", False)
    monkeypatch.setattr(settings, "mcp_tasks_enabled", True)
    with pytest.raises(ToolTaskReply):
        await poll(gateway_db, tool.name, binding, upstream_id)
    assert CONNECTED[-1][1] == "Bearer account-a", "an off period alone: the poll goes on"

    monkeypatch.setattr(settings, "mcp_tasks_enabled", False)
    await authorize(gateway_db, gateway, "ann@example.com", "account-b")
    monkeypatch.setattr(settings, "mcp_tasks_enabled", True)
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)


@pytest.mark.asyncio
async def test_a_task_made_while_a_sign_in_is_half_written_stays_on_the_token_it_ran_on(gateway_db, gateway_rows, gateway_engine, monkeypatch):
    """A sign-in as account B pauses before storing B's token. A call made in that moment carries account A's token: it
    is bound to A's generation, never to B's. After B's token is stored, the task's get, update and cancel are refused,
    and none opens a session."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "ann@example.com", "account-a")
    generation_a = login_generation(gateway_db, gateway, "ann@example.com")

    paused, resume = asyncio.Event(), asyncio.Event()
    store = DatabaseTokenBackend.store_tokens

    async def store_after_a_pause(self, **kwargs):
        paused.set()
        await resume.wait()
        return await store(self, **kwargs)

    monkeypatch.setattr(DatabaseTokenBackend, "store_tokens", store_after_a_pause)
    signing_in = sessionmaker(bind=gateway_engine, autoflush=False, expire_on_commit=False)()
    sign_in = asyncio.create_task(authorize(signing_in, gateway, "ann@example.com", "account-b"))
    await asyncio.wait_for(paused.wait(), 5)

    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id
    assert CONNECTED[-1][1] == "Bearer account-a"
    assert binding.upstream_login == f"stored:{gateway}:ann@example.com:{generation_a}", "bound to the generation of the token it ran on"

    resume.set()
    await asyncio.wait_for(sign_in, 5)
    signing_in.close()
    monkeypatch.setattr(DatabaseTokenBackend, "store_tokens", store)
    assert await TokenStorageService(gateway_db).get_user_token(gateway, "ann@example.com") == "account-b"
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)


@pytest.mark.asyncio
async def test_a_call_whose_token_a_sign_in_replaced_before_it_was_bound_is_not_a_task(gateway_db, gateway_rows, monkeypatch):
    """The other order: a call reads account A's token, account B signs in completely, and only then does the call
    work out its login. The stored token is B's now, so A's token on the call can't be bound to B's generation:
    the call runs inline, never as a task under B's generation."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "ann@example.com", "account-a")
    reached, resume = asyncio.Event(), asyncio.Event()
    bind = tool_service_module.bound_login

    async def bind_after_a_pause(*args, **kwargs):
        reached.set()
        await resume.wait()
        return await bind(*args, **kwargs)

    monkeypatch.setattr(tool_service_module, "bound_login", bind_after_a_pause)
    call = asyncio.create_task(invoke(gateway_db, tool.name))
    await asyncio.wait_for(reached.wait(), 5)
    with sessionmaker(bind=gateway_db.get_bind(), autoflush=False, expire_on_commit=False)() as signing_in:
        await authorize(signing_in, gateway, "ann@example.com", "account-b")
    resume.set()
    result = await asyncio.wait_for(call, 10)
    assert result.content[0].text == "report:7:inline" and CONNECTED[-1][1] == "Bearer account-a"
    assert SEEN == [("a", "tools/call", "report", {}, None)], "the upstream was never told of Tasks"


@pytest.mark.asyncio
async def test_a_refresh_that_overlaps_a_sign_in_never_puts_the_older_token_back(gateway_db, gateway_rows, gateway_engine, monkeypatch):
    """A refresh of account A's token waits on the provider while account B signs in on the same stored login. The
    refresh then finds the row rewritten and keeps B's token, so B's sign-in and its generation stay together. Both
    sign-ins carry the same refresh token, as a vendor may hand out: the rewrite shows anyway."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "ann@example.com", "account-a")
    expire(gateway_db, gateway, "ann@example.com", monkeypatch, refreshed="account-a-refreshed")
    asked, answer = asyncio.Event(), asyncio.Event()

    async def provider_answers_later(*_args, **_kwargs):
        asked.set()
        await answer.wait()
        return {"access_token": "account-a-refreshed", "refresh_token": "refresh-2", "expires_in": 3600}

    monkeypatch.setattr("mcpgateway.services.token_backends.db_backend.OAuthManager.refresh_token", provider_answers_later)
    refreshing = sessionmaker(bind=gateway_engine, autoflush=False, expire_on_commit=False)()
    refresh = asyncio.create_task(TokenStorageService(refreshing).get_user_token(gateway, "ann@example.com"))
    await asyncio.wait_for(asked.wait(), 5)

    await authorize(gateway_db, gateway, "ann@example.com", "account-b")
    generation_b = login_generation(gateway_db, gateway, "ann@example.com")
    answer.set()
    assert await asyncio.wait_for(refresh, 5) == "account-b", "the refresh hands back what the row holds"
    refreshing.close()
    with sessionmaker(bind=gateway_engine)() as fresh:
        assert await TokenStorageService(fresh).get_user_token(gateway, "ann@example.com") == "account-b"
        stored, generation = stored_login_pair(fresh, gateway, "ann@example.com")
    assert generation == generation_b


@pytest.mark.asyncio
async def test_replacing_the_gateways_client_certificate_ends_a_running_tasks_polls(gateway_db, gateway_rows):
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", client_cert="CERTIFICATE-1", client_key="KEY-1")
    with pytest.raises(ToolTaskCreated) as created:
        await invoke(gateway_db, tool.name)
    binding, upstream_id = created.value.binding, created.value.result.task_id
    assert ":tls:" in binding.upstream_login and "CERTIFICATE" not in binding.upstream_login

    gateway = gateway_db.get(DbGateway, tool.gateway_id)
    gateway.client_cert = "CERTIFICATE-2"
    gateway_db.commit()
    await tool_lookup_cache.invalidate(tool.name, gateway_id=str(tool.gateway_id))
    await refused_everywhere(gateway_db, tool.name, binding, upstream_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("tables", ["made by Tasks earlier", "never made"])
@pytest.mark.parametrize("switch", ["off", "on"])
async def test_a_sign_in_runs_exactly_what_it_runs_without_tasks(tmp_path, monkeypatch, tables, switch):
    """Storing a fresh authorization runs no Tasks code, with the switch off or on: the same SQL statements in the same
    order as the storage's own two steps (the team lookup, then the backend's store), no more work handed to a thread
    than they hand, and nothing on an mcp_* table, whether or not the Tasks tables are there."""
    # First-Party
    import mcpgateway.db as db_mod  # pylint: disable=import-outside-toplevel

    assert settings.mcp_tasks_enabled is False
    monkeypatch.setattr(settings, "mcp_tasks_enabled", switch == "on")
    engine = create_engine(f"sqlite:///{tmp_path}/gateway.db")
    db_mod.Base.metadata.create_all(bind=engine)
    if tables == "made by Tasks earlier":
        task_handles.create(engine)
        login_generations.create(engine)
    with sessionmaker(bind=engine, expire_on_commit=False)() as db:
        gateway = DbGateway(name="reports", slug="reports", url="http://upstream.test/mcp", transport="STREAMABLEHTTP", capabilities={}, auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
        db.add(gateway)
        db.commit()
        gateway_id = gateway.id

    statements, jobs = [], []
    event.listen(engine, "before_cursor_execute", lambda _conn, _cursor, statement, *_rest: statements.append(statement))
    loop = asyncio.get_running_loop()
    run_in_executor = loop.run_in_executor
    monkeypatch.setattr(loop, "run_in_executor", lambda *args: jobs.append(args[1]) or run_in_executor(*args))

    def tokens(user):
        return {"gateway_id": gateway_id, "user_id": "vendor-account", "app_user_email": user, "access_token": "token", "refresh_token": "refresh", "expires_in": 3600, "scopes": []}

    async def run(sign_in):
        statements.clear()
        jobs.clear()
        with sessionmaker(bind=engine, expire_on_commit=False)() as db:
            await sign_in(TokenStorageService(db))
        return list(statements), len(jobs)

    async def storage_steps(storage):
        team_id = storage._get_team_id(gateway_id, "bob@example.com")  # pylint: disable=protected-access
        await storage._backend.store_tokens(team_id=team_id, **tokens("bob@example.com"))  # pylint: disable=protected-access

    without_tasks = await run(storage_steps)
    signed_in = await run(lambda storage: storage.store_tokens(**tokens("ann@example.com")))
    assert signed_in == without_tasks
    assert without_tasks[0] and not [statement for statement in signed_in[0] if "mcp_" in statement]
    assert inspect(engine).has_table(login_generations.name) == (tables == "made by Tasks earlier")


REGISTRY_REQUESTS: list = []  # (session number, Authorization it was opened with, method) for each request on a registry session
REGISTRY_OPENED: list = []  # the registry's session requests, in the order it opened sessions


async def in_process_registry_session(req):
    """The upstream session registry's session factory: the toy upstream at ``req.url``, recording each request's login."""
    ready, shutdown, held = asyncio.Event(), asyncio.Event(), {}

    async def own():
        async with Client(UPSTREAMS[req.url], mode="2026-07-28") as client:
            keep_caller_capabilities(client)
            held["client"] = client
            ready.set()
            await shutdown.wait()

    number = len(REGISTRY_OPENED)
    REGISTRY_OPENED.append(req)
    owner = asyncio.create_task(own())
    await ready.wait()
    client, login = held["client"], dict(req.headers).get("Authorization")
    send = client.session._dispatcher.send_raw_request  # pylint: disable=protected-access

    async def recorded(method, params, opts):
        REGISTRY_REQUESTS.append((number, login, method))
        return await send(method, params, opts)

    client.session._dispatcher.send_raw_request = recorded  # pylint: disable=protected-access
    return client.session, SessionLifecycle(owner_task=owner, shutdown_event=shutdown, client=client)


@pytest.mark.asyncio
async def test_a_task_made_on_a_reused_downstream_session_runs_on_its_own_login(gateway_db, gateway_rows, login_plugin, monkeypatch):
    """A downstream session that called on login A and then makes a task on login B: the task runs on B's own upstream session.

    The upstream session registry keys sessions by the downstream session, the gateway and the login (fix/session-per-login),
    so a handle that records login B never belongs to a task that ran on A's session.
    """
    registry = UpstreamSessionRegistry(session_factory=in_process_registry_session)
    monkeypatch.setattr("mcpgateway.services.tool_service.get_upstream_session_registry", lambda: registry)
    REGISTRY_REQUESTS.clear()
    REGISTRY_OPENED.clear()
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", auth_type="oauth", oauth_config=AUTHORIZATION_CODE)
    gateway = str(tool.gateway_id)
    await authorize(gateway_db, gateway, "acct-a@accounts.test", "token-a")
    await authorize(gateway_db, gateway, "acct-b@accounts.test", "token-b")
    downstream = {"mcp-session-id": "downstream-" + uuid.uuid4().hex}
    try:
        monkeypatch.setenv("TEST_TASKS_STORED_USER", "acct-a@accounts.test")
        assert (await invoke(gateway_db, tool.name, meta=NO_TASKS, request_headers=downstream)).content[0].text == "report:7:inline"
        monkeypatch.setenv("TEST_TASKS_STORED_USER", "acct-b@accounts.test")
        with pytest.raises(ToolTaskCreated) as created:
            await invoke(gateway_db, tool.name, request_headers=downstream)
    finally:
        await registry.close_all()
    assert CONNECTED == [], "every upstream session came from the registry"
    assert created.value.binding.upstream_login.startswith(f"stored:{gateway}:acct-b@accounts.test:")
    calls = [request for request in REGISTRY_REQUESTS if request[2] == "tools/call"]
    assert calls == [(0, "Bearer token-a", "tools/call"), (1, "Bearer token-b", "tools/call")]


@pytest.mark.asyncio
async def test_a_task_made_after_the_client_certificate_is_replaced_runs_on_a_session_opened_with_the_new_one(gateway_db, gateway_rows, monkeypatch):
    """A downstream session called the connector with its first client certificate; an admin replaces the certificate,
    and the same downstream session makes a task. The task runs on an upstream session opened after the replacement,
    never on the one opened with the old certificate, so the certificate its handle records is the one it ran on.

    The upstream session registry keys sessions by the call's TLS client identity too (fix/session-per-login).
    """
    registry = UpstreamSessionRegistry(session_factory=in_process_registry_session)
    monkeypatch.setattr("mcpgateway.services.tool_service.get_upstream_session_registry", lambda: registry)
    REGISTRY_REQUESTS.clear()
    REGISTRY_OPENED.clear()
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com", client_cert="CERTIFICATE-1", client_key="KEY-1")
    downstream = {"mcp-session-id": "downstream-" + uuid.uuid4().hex}
    try:
        assert (await invoke(gateway_db, tool.name, meta=NO_TASKS, request_headers=downstream)).content[0].text == "report:7:inline"
        gateway = gateway_db.get(DbGateway, tool.gateway_id)
        gateway.client_cert = "CERTIFICATE-2"
        gateway_db.commit()
        await tool_lookup_cache.invalidate(tool.name, gateway_id=str(tool.gateway_id))
        with pytest.raises(ToolTaskCreated) as created:
            await invoke(gateway_db, tool.name, request_headers=downstream)
    finally:
        await registry.close_all()
    assert CONNECTED == [], "every upstream session came from the registry"
    assert ":tls:" in created.value.binding.upstream_login
    calls = [(number, method) for number, _login, method in REGISTRY_REQUESTS if method == "tools/call"]
    assert calls == [(0, "tools/call"), (1, "tools/call")], "the task's call went out on a session opened after the replacement"


@pytest.mark.asyncio
async def test_a_direct_proxy_call_never_relays_tasks_and_answers_inline(gateway_db, gateway_rows, monkeypatch):
    """A direct-proxy gateway passes the call through without working out a login, so the call is never a task."""
    tool = gateway_rows("a", f"reports-{uuid.uuid4().hex[:6]}", owner="a-admin@example.com")
    gateway_db.get(DbGateway, tool.gateway_id).gateway_mode = "direct_proxy"
    gateway_db.commit()
    monkeypatch.setattr(settings, "mcpgateway_direct_proxy_enabled", True)
    result = await ToolService().invoke_tool_direct(str(tool.gateway_id), tool.name, {"n": 7}, meta_data=DECLARES_TASKS, user_email="ann@example.com", token_teams=None)
    assert result.content[0].text == "report:7:inline"
    assert SEEN == [("a", "tools/call", "report", {}, None)]


# ---- the handle store ----------------------------------------------------------------------------------------


@pytest.fixture
def sessions(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/gw.db")
    return sessionmaker(bind=engine)


def upstream_task(task_id="up-0123456789abcdef0123456789abcdef", ttl_ms: Optional[int] = 60_000):
    return UpstreamTask.model_validate({"resultType": "task", "taskId": task_id, "status": "working", "ttlMs": ttl_ms})


ANN = TaskOwner("ann@example.com", ["t2", "t1"], None)


def test_a_handle_is_short_random_and_never_shows_the_upstream_id(sessions):
    task = upstream_task()
    with sessions() as db:
        first = create_handle(db, task, BOUND, "reports-report", {}, ANN)
        second = create_handle(db, task, BOUND, "other-report", {}, ANN)
    for handle in (first, second):
        assert handle.startswith("task-") and len(handle) <= 128
        assert set(handle) <= set(string.ascii_letters + string.digits + "-_")
        assert task.task_id not in handle
    assert first != second


def test_a_handle_is_committed_before_it_is_handed_out(sessions):
    with sessions() as db:
        handle = create_handle(db, upstream_task(), TaskBinding("gw-1", "tool-1", "stored:gw-1:acct-1@accounts.test:g1"), "reports-report", {"account": "connection:1"}, ANN)
    with sessions() as other_worker:
        row = load_handle(other_worker, handle, ANN)
    assert (row.upstream_task_id, row.tool_name, row.gateway_arguments) == ("up-0123456789abcdef0123456789abcdef", "reports-report", {"account": "connection:1"})
    assert (row.gateway_id, row.tool_id, row.upstream_login) == ("gw-1", "tool-1", "stored:gw-1:acct-1@accounts.test:g1")


@pytest.mark.parametrize(
    "asker",
    [
        TaskOwner("bob@example.com", ["t1", "t2"], None),
        TaskOwner("ann@example.com", ["t1"], None),
        TaskOwner("ann@example.com", None, None),
        TaskOwner("ann@example.com", ["t1", "t2"], "server-1"),
    ],
    ids=["another person", "another team scope", "an unscoped token", "another server address"],
)
def test_only_its_owner_can_load_a_handle(sessions, asker):
    with sessions() as db:
        handle = create_handle(db, upstream_task(), BOUND, "reports-report", {}, ANN)
        assert load_handle(db, handle, asker) is None
        assert load_handle(db, handle, TaskOwner("ann@example.com", ["t1", "t2"], None)) is not None


def test_unknown_and_expired_handles_load_nothing(sessions):
    with sessions() as db:
        handle = create_handle(db, upstream_task(), BOUND, "reports-report", {}, ANN)
        assert load_handle(db, "task-" + secrets.token_urlsafe(16), ANN) is None
        assert load_handle(db, "up-0123456789abcdef0123456789abcdef", ANN) is None
        db.execute(update(task_handles).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        db.commit()
        assert load_handle(db, handle, ANN) is None


def test_a_handle_table_of_an_earlier_version_is_left_alone(sessions):
    with sessions() as db:
        db.execute(text("create table mcp_task_handles (id varchar(64) primary key, upstream_task_id varchar(512), tool_name varchar(767), "
                        "gateway_arguments json, owner_email varchar(255), token_teams json, server_id varchar(64), created_at timestamp, expires_at timestamp)"))
        db.execute(text("insert into mcp_task_handles values ('task-earlier', 'up-1', 'reports-report', '{}', 'ann@example.com', '[\"t1\", \"t2\"]', null, "
                        ":now, :later)"), {"now": datetime.now(timezone.utc), "later": datetime.now(timezone.utc) + timedelta(days=1)})
        db.commit()
        handle = create_handle(db, upstream_task(), BOUND, "reports-report", {}, ANN)
        assert load_handle(db, handle, ANN) is not None
        assert load_handle(db, "task-earlier", ANN) is None, "an earlier table's handle is not found"
        assert db.execute(text("select count(*) from mcp_task_handles")).scalar() == 1, "the earlier table is left as it was"


@pytest.mark.parametrize("ttl_ms, lives", [(60_000, timedelta(minutes=1)), (None, timedelta(days=7)), (30 * 86_400_000, timedelta(days=7))])
def test_a_handle_lives_as_long_as_its_task_and_at_most_seven_days(sessions, ttl_ms, lives):
    with sessions() as db:
        handle = create_handle(db, upstream_task(ttl_ms=ttl_ms), BOUND, "reports-report", {}, ANN)
        row = db.execute(select(task_handles).where(task_handles.c.id == handle)).one()
    assert abs((row.expires_at - row.created_at) - lives) < timedelta(seconds=1)


@pytest.mark.parametrize(
    "answer",
    [
        {"status": "input_required", "inputRequests": {"q": {"method": "elicitation/create", "params": {"message": "OK?"}}}},
        {"status": "completed", "result": {"content": [{"type": "text", "text": "no"}], "isError": True}},
        {"status": "failed", "error": {"code": -32603, "message": "boom"}},
    ],
    ids=["input_required", "completed with a tool error", "failed"],
)
def test_every_status_reaches_the_client_as_it_came_with_the_handle_and_a_floored_poll(answer):
    upstream_answer = {"resultType": "complete", "taskId": "up-1", "pollIntervalMs": 100, "_meta": {types.SERVER_INFO_META_KEY: {"name": "up"}, "trace": "t"}, **answer}
    assert for_client(upstream_answer, "task-abc") == {**upstream_answer, "taskId": "task-abc", "pollIntervalMs": 2000, "_meta": {"trace": "t"}}
    assert for_client({**upstream_answer, "pollIntervalMs": 5000}, "task-abc")["pollIntervalMs"] == 5000


# ---- the transport: discover, the task answer, and tasks/* -----------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled, listed", [(True, True), (False, False)])
async def test_discover_lists_tasks_only_with_the_flag_on(monkeypatch, enabled, listed):
    monkeypatch.setattr(settings, "mcp_tasks_enabled", enabled)
    discovered = await tr.mcp_app._handle_discover(types_ctx(protocol_version="2026-07-28"), None)  # the SDK's server/discover answer
    assert (TASKS_EXTENSION in (discovered.capabilities.extensions or {})) is listed


def test_the_old_handshake_offers_no_tasks(tasks_on):
    capabilities = tr.mcp_app.get_capabilities(protocol_version="2025-11-25")  # what initialize answers with
    assert TASKS_EXTENSION not in (capabilities.extensions or {})
    assert getattr(capabilities, "tasks", None) is None


def test_with_the_flag_off_tasks_methods_stay_unknown():
    assert settings.mcp_tasks_enabled is False
    for method in ("tasks/get", "tasks/update", "tasks/cancel"):
        assert tr.mcp_app.get_request_handler(method) is None  # the SDK answers -32601 Method not found, as before


ANN_CONTEXT = {"email": "ann@example.com", "teams": ["t1", "t2"], "is_admin": False, "is_authenticated": True}
STORED = TaskBinding("gw-a", "tool-a", "stored:gw-a:acct-1@accounts.test:g1")


@pytest.fixture
def gateway(monkeypatch, sessions):
    """Who calls (as ``gateway.caller``), the database, and a spy for the tool invocation."""

    class Gateway:
        caller = ("default_server_id", ANN_CONTEXT)
        invoke = AsyncMock()

    @asynccontextmanager
    async def get_db():
        db = sessions()
        try:
            yield db
            db.commit()
        finally:
            db.close()

    async def resolve():
        return Gateway.caller[0], {}, Gateway.caller[1]

    monkeypatch.setattr(settings, "mcp_tasks_enabled", True)
    monkeypatch.setattr(tr, "get_db", get_db)
    monkeypatch.setattr(tr, "_resolve_request_context", resolve)
    monkeypatch.setattr(tr, "_should_enforce_streamable_rbac", lambda _ctx: False)
    monkeypatch.setattr(tr, "_check_server_oauth_enforcement", AsyncMock())
    monkeypatch.setattr(tr.tool_service, "invoke_tool", Gateway.invoke)
    return Gateway


def task_request(method="tasks/get", declares=True, version="2026-07-28", params=None):
    meta = client_meta({TASKS_EXTENSION: {}} if declares else {})
    return types_ctx(protocol_version=version, method=method, meta=meta, params=params or {})


def types_ctx(**fields):
    ctx = AsyncMock()
    for name, value in fields.items():
        setattr(ctx, name, value)
    return ctx


async def hand_out_task(gateway) -> str:
    gateway.invoke.side_effect = ToolTaskCreated(upstream_task("up-42"), frozenset({"n"}), STORED)
    answer = await tr.call_tool("reports-report", {"n": 7, "account": "connection:1"})
    gateway.invoke.reset_mock(side_effect=True)
    return answer["taskId"]


@pytest.mark.asyncio
async def test_a_task_answer_gets_a_handle_bound_to_its_caller_tool_gateway_and_login(gateway, sessions):
    task = UpstreamTask.model_validate({**upstream_task("up-42").model_dump(by_alias=True), "pollIntervalMs": 250, "_meta": {types.SERVER_INFO_META_KEY: {"name": "up"}}})
    gateway.invoke.side_effect = ToolTaskCreated(task, frozenset({"n"}), STORED)
    answer = await tr.call_tool("reports-report", {"n": 7, "account": "connection:1"})
    assert answer == {"resultType": "task", "taskId": answer["taskId"], "status": "working", "ttlMs": 60_000, "pollIntervalMs": 2000}
    with sessions() as db:
        row = load_handle(db, answer["taskId"], TaskOwner("ann@example.com", ["t1", "t2"], None))
    assert (row.upstream_task_id, row.tool_name, row.gateway_arguments) == ("up-42", "reports-report", {"account": "connection:1"})
    assert (row.gateway_id, row.tool_id, row.upstream_login) == ("gw-a", "tool-a", "stored:gw-a:acct-1@accounts.test:g1")


@pytest.mark.asyncio
async def test_the_owner_polls_through_the_tools_access_path_where_the_task_was_made(gateway):
    handle = await hand_out_task(gateway)
    gateway.invoke.side_effect = ToolTaskReply({"resultType": "complete", "taskId": "up-42", "status": "completed", "result": {"content": [{"type": "text", "text": "report:7"}]}})
    answer = await tr._adapt_task_request(task_request(), TaskParams(taskId=handle))
    assert answer == {"resultType": "complete", "taskId": handle, "status": "completed", "result": {"content": [{"type": "text", "text": "report:7"}]}, "pollIntervalMs": 2000}
    kwargs = gateway.invoke.await_args.kwargs
    assert kwargs["task_op"] == TaskOperation("tasks/get", "up-42", STORED)
    assert (kwargs["name"], kwargs["arguments"], kwargs["user_email"], kwargs["token_teams"], kwargs["require_model_visible"]) == ("reports-report", {"account": "connection:1"}, "ann@example.com", ["t1", "t2"], True)


@pytest.mark.asyncio
async def test_an_update_carries_the_clients_answers_to_the_upstream(gateway):
    handle = await hand_out_task(gateway)
    gateway.invoke.side_effect = ToolTaskReply({"resultType": "complete"})
    params = {"taskId": handle, "inputResponses": {"q": {"action": "accept", "content": {"ok": True}}}}
    request = task_request("tasks/update", params=params)
    with patch.object(type(tr.mcp_app), "request_context", new_callable=PropertyMock, return_value=request):
        assert await tr._adapt_task_request(request, TaskParams.model_validate(params)) == {"resultType": "complete"}
    kwargs = gateway.invoke.await_args.kwargs
    assert kwargs["task_op"] == TaskOperation("tasks/update", "up-42", STORED)
    assert kwargs["input_responses"]["q"].content == {"ok": True}


@pytest.mark.asyncio
async def test_the_upstreams_error_reaches_the_client_once_dock_let_the_request_through(gateway):
    handle = await hand_out_task(gateway)
    gateway.invoke.side_effect = ToolTaskReply(error=types.ErrorData(code=-32603, message="the job store is down", data={"retry": True}))
    with pytest.raises(MCPError) as failed:
        await tr._adapt_task_request(task_request("tasks/update"), TaskParams(taskId=handle))
    assert (failed.value.error.code, failed.value.error.message, failed.value.error.data) == (-32603, "the job store is down", {"retry": True})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome, message",
    [(ToolTimeoutError("Tool invocation timed out after 60s"), "The task's server did not answer in time"), (None, "The task's server could not be reached")],
    ids=["the upstream timed out", "the upstream could not be reached"],
)
async def test_a_failure_on_the_way_is_not_reported_as_not_found(gateway, outcome, message):
    handle = await hand_out_task(gateway)
    if outcome is None:
        gateway.invoke.return_value = SimpleNamespace(content=[], is_error=True)
    else:
        gateway.invoke.side_effect = outcome
    with pytest.raises(MCPError) as failed:
        await tr._adapt_task_request(task_request(), TaskParams(taskId=handle))
    assert (failed.value.error.code, failed.value.error.message) == (types.INTERNAL_ERROR, message)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "caller",
    [
        ("default_server_id", {**ANN_CONTEXT, "email": "bob@example.com"}),
        ("default_server_id", {**ANN_CONTEXT, "teams": ["t1"]}),
        ("server-1", ANN_CONTEXT),
    ],
    ids=["another person", "another team scope", "another server address"],
)
async def test_someone_else_polling_a_handle_never_reaches_the_upstream(gateway, caller):
    handle = await hand_out_task(gateway)
    gateway.caller = caller
    for method in ("tasks/get", "tasks/update", "tasks/cancel"):
        with pytest.raises(MCPError) as refused:
            await tr._adapt_task_request(task_request(method), TaskParams(taskId=handle))
        assert (refused.value.error.code, refused.value.error.message) == (types.INVALID_PARAMS, "Task not found")
    gateway.invoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_and_expired_handles_never_reach_the_upstream(gateway, sessions):
    handle = await hand_out_task(gateway)
    with sessions() as db:
        db.execute(update(task_handles).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        db.commit()
    for task_id in (handle, "task-" + secrets.token_urlsafe(16), "up-42"):
        with pytest.raises(MCPError) as refused:
            await tr._adapt_task_request(task_request(), TaskParams(taskId=task_id))
        assert refused.value.error.code == types.INVALID_PARAMS
    gateway.invoke.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "refusal",
    [
        ToolTaskRefused("reports-report"),
        ToolNotFoundError("Tool not found: reports-report"),
        PluginViolationError(message="denied", violation=PluginViolation(reason="no", description="no", code="DENY", details={})),
        ToolInvocationError("Please authorize reports first."),
    ],
    ids=["the tool, its gateway or its login is no longer the task's", "the tool is gone or hidden", "a plugin refuses", "the login is gone"],
)
async def test_dock_refusing_reads_as_task_not_found(gateway, refusal):
    handle = await hand_out_task(gateway)
    gateway.invoke.side_effect = refusal
    with pytest.raises(MCPError) as refused:
        await tr._adapt_task_request(task_request(), TaskParams(taskId=handle))
    assert (refused.value.error.code, refused.value.error.message) == (types.INVALID_PARAMS, "Task not found")


@pytest.mark.asyncio
async def test_a_caller_without_tools_execute_reads_as_task_not_found(gateway, monkeypatch):
    handle = await hand_out_task(gateway)
    monkeypatch.setattr(tr, "_should_enforce_streamable_rbac", lambda _ctx: True)
    monkeypatch.setattr(tr, "_check_scoped_permission", lambda _ctx, _perm: False)
    with pytest.raises(MCPError) as refused:
        await tr._adapt_task_request(task_request(), TaskParams(taskId=handle))
    assert refused.value.error.code == types.INVALID_PARAMS
    gateway.invoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_request_that_does_not_declare_tasks_is_refused_with_32021(gateway):
    handle = await hand_out_task(gateway)
    with pytest.raises(MCPError) as refused:
        await tr._adapt_task_request(task_request(declares=False), TaskParams(taskId=handle))
    assert refused.value.error.code == types.MISSING_REQUIRED_CLIENT_CAPABILITY
    assert refused.value.error.data == {"requiredCapabilities": {"extensions": {TASKS_EXTENSION: {}}}}
    gateway.invoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_handshake_era_request_finds_no_such_method(gateway):
    handle = await hand_out_task(gateway)
    with pytest.raises(MCPError) as refused:
        await tr._adapt_task_request(task_request(version="2025-11-25"), TaskParams(taskId=handle))
    assert (refused.value.error.code, refused.value.error.message) == (types.METHOD_NOT_FOUND, "Method not found")
    gateway.invoke.assert_not_awaited()
