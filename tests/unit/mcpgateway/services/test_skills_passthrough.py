# -*- coding: utf-8 -*-
"""Skills over MCP passed through from upstream servers (MCP_SKILLS_ENABLED).

The upstreams here are real in-process MCP SDK servers that serve the skills extension.
The gateway rows, tools and teams live in an in-memory database, so the visibility query,
the ``tool_list`` plugin path and the model-facing filter are the ones ``tools/list`` runs.
"""

# Standard
import asyncio
from contextlib import asynccontextmanager, contextmanager
import hashlib
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

# Third-Party
from cpex.framework import PluginResult
from mcp import Client
from mcp.server.extension import Extension, MethodBinding
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, PaginatedRequestParams, RequestParams, TextResourceContents
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

# First-Party
from mcpgateway.config import settings
from mcpgateway.db import Base, Gateway, Server, Tool
from mcpgateway.services import mcp_catalog_service as catalog
from mcpgateway.services.mcp_apps import MCP_UI_EXTENSION
from mcpgateway.services import skills_service as skills
from mcpgateway.transports import streamablehttp_transport as tr

EXTENSION = {"extensions": {skills.SKILLS_EXTENSION: {}}}
ALICE = ("alice@a.example", ["team-a"])  # team A, which has the connectors alpha and beta
EVE = ("eve@b.example", ["team-b"])  # team B, which has the connector gamma
ZED = ("zed@z.example", ["team-z"])  # a team with no connectors
APP_ONLY = {MCP_UI_EXTENSION: {"visibility": ["app"]}}  # a tool only an app may call, which tools/list leaves out


def reader(text):
    def read() -> str:
        return text

    return read


def toy(description: str, ttl_ms: int) -> tuple[MCPServer, dict[str, str]]:
    """An upstream serving one skill, ``pdf``, with one supporting file."""
    files = {
        "skill://pdf/SKILL.md": f"---\nname: pdf\ndescription: {description}\n---\n\nRead `references/forms.md`.\n",
        "skill://pdf/references/forms.md": f"# Forms ({description})\n",
    }

    def entry():
        manifest = [{"uri": uri, "digest": "sha256:" + hashlib.sha256(text.encode()).hexdigest(), "size": len(text.encode())} for uri, text in files.items()]
        return {"uri": "skill://pdf/SKILL.md", "frontmatter": {"name": "pdf", "description": description}, "resources": manifest}

    class GetParams(RequestParams):
        uri: str

    class Skills(Extension):
        identifier = skills.SKILLS_EXTENSION

        def methods(self):
            async def list_(_ctx, _params):
                return {"skills": [entry()], "ttlMs": ttl_ms, "cacheScope": "public"}

            async def get(_ctx, params):
                if params.uri != "skill://pdf/SKILL.md":
                    raise MCPError(code=INVALID_PARAMS, message=f"no skill {params.uri}")
                return {"skill": entry(), "ttlMs": ttl_ms, "cacheScope": "public"}

            return [MethodBinding("skills/list", PaginatedRequestParams, list_), MethodBinding("skills/get", GetParams, get)]

    server = MCPServer(f"toy-{description}", extensions=[Skills()])
    for uri, text in files.items():
        server.resource(uri, mime_type="text/markdown")(reader(text))
    return server, files


def paged_toy(pages: int) -> tuple[MCPServer, dict[str, str]]:
    """An upstream whose skills/list gives one skill per page, over ``pages`` pages."""

    class Skills(Extension):
        identifier = skills.SKILLS_EXTENSION

        def methods(self):
            async def list_(_ctx, params):
                page = int(params.cursor or 1)
                more = {"nextCursor": str(page + 1)} if page < pages else {}
                return {"skills": [{"uri": f"skill://s{page}/SKILL.md", "frontmatter": {"name": f"s{page}"}, "resources": []}], "ttlMs": 1000, **more}

            return [MethodBinding("skills/list", PaginatedRequestParams, list_)]

    return MCPServer(f"paged-{pages}", extensions=[Skills()]), {}


UPSTREAMS = {
    "https://a.example/mcp": toy("alpha", 60000),
    "https://b.example/mcp": toy("beta", 30000),
    "https://paged-20.example/mcp": paged_toy(20),
    "https://paged-21.example/mcp": paged_toy(21),
}


@pytest.fixture
def db(monkeypatch):
    """Team A has alpha and beta (both serve skills), plain (no skills) and empty (skills, no tool); team B has gamma."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    monkeypatch.setattr("mcpgateway.services.base_service.is_user_admin", lambda _db, _email: False)
    with Session(engine) as session:
        for gid, slug, team, url, caps in (
            ("gw-a", "alpha", "team-a", "https://a.example/mcp", EXTENSION),
            ("gw-b", "beta", "team-a", "https://b.example/mcp", EXTENSION),
            ("gw-c", "gamma", "team-b", "https://a.example/mcp", EXTENSION),
            ("gw-plain", "plain", "team-a", "https://a.example/mcp", {"tools": {}}),
            ("gw-empty", "empty", "team-a", "https://a.example/mcp", EXTENSION),
        ):
            gateway = Gateway(id=gid, name=slug, slug=slug, url=url, transport="STREAMABLEHTTP", capabilities=caps, team_id=team, visibility="team")
            session.add(gateway)
            if gid != "gw-empty":  # each tool is listed as <slug>-search
                session.add(Tool(id=f"t-{slug}", original_name="search", custom_name="search", input_schema={"type": "object"}, gateway=gateway, team_id=team, visibility="team"))
        session.commit()
        yield session
    engine.dispose()


@pytest.fixture
def upstreams(monkeypatch):
    """Route every upstream connection to its in-process toy; record the headers each one was opened with."""
    opened = []

    @asynccontextmanager
    async def connect(gateway, headers):
        opened.append((gateway.id, headers))
        if gateway.url not in UPSTREAMS:
            raise ConnectionError("unreachable")
        async with Client(UPSTREAMS[gateway.url][0], mode="2026-07-28") as client:
            yield client

    monkeypatch.setattr(skills, "_connect", connect)
    return opened


def hide_gateway(monkeypatch, gateway_id):
    """A tool_list plugin that hides one gateway's tools, run through the real filter_listed_tools."""

    class Manager:
        def has_hooks_for(self, _hook):
            return True

        async def invoke_hook(self, _hook, payload, global_context, violations_as_exceptions):
            kept = [tool for tool in payload.tools if tool.gateway_id != gateway_id]
            return PluginResult(modified_payload=payload.model_copy(update={"tools": kept})), None

    async def manager(_server_id):
        return Manager()

    monkeypatch.setattr("mcpgateway.plugins.tool_list.get_plugin_manager", manager)


async def connectors_of(db, caller, server_id=None):
    email, teams = caller
    return await skills.skill_connectors(db, server_id=server_id, user_email=email, token_teams=teams)


async def listing(db, caller, server_id=None):
    email, teams = caller
    return await skills.list_skills(await connectors_of(db, caller, server_id), user_email=email, token_teams=teams)


async def get(db, caller, uri):
    email, teams = caller
    return await skills.get_skill(await connectors_of(db, caller), uri, user_email=email, token_teams=teams)


async def read(db, caller, uri):
    email, teams = caller
    return await skills.read_skill_file(await connectors_of(db, caller), uri, user_email=email, token_teams=teams)


def sha(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


@pytest.mark.parametrize(
    "prefix, uri",
    [("alpha", "skill://pdf/SKILL.md"), ("alpha", "skill://acme/billing/refunds/SKILL.md"), ("my-slack", "skill://pdf/references/forms.md")],
)
def test_a_prefixed_uri_splits_back_into_its_prefix_and_the_upstream_uri(prefix, uri):
    assert skills.split_uri(skills.prefix_uri(prefix, uri)) == (prefix, uri)


@pytest.mark.parametrize("uri", ["skill://alpha", "skill://alpha/", "skill:///pdf/SKILL.md", "file:///alpha/SKILL.md", "https://alpha/pdf"])
def test_uris_without_a_prefix_and_a_path_are_not_skill_uris(uri):
    assert skills.split_uri(uri) is None


def test_only_skill_uris_get_a_prefix():
    assert skills.prefix_uri("alpha", "file:///pdf/SKILL.md") == "file:///pdf/SKILL.md"


@pytest.mark.asyncio
async def test_two_connectors_serving_the_same_skill_list_it_under_their_own_prefixes(db, upstreams):
    result = await listing(db, ALICE)

    assert {k: result[k] for k in ("resultType", "ttlMs", "cacheScope")} == {"resultType": "complete", "ttlMs": 30000, "cacheScope": "private"}
    by_uri = {skill["uri"]: skill for skill in result["skills"]}
    assert set(by_uri) == {"skill://alpha-gw-a/pdf/SKILL.md", "skill://beta-gw-b/pdf/SKILL.md"}
    for name, prefix, (_, files) in (("alpha", "alpha-gw-a", UPSTREAMS["https://a.example/mcp"]), ("beta", "beta-gw-b", UPSTREAMS["https://b.example/mcp"])):
        skill = by_uri[f"skill://{prefix}/pdf/SKILL.md"]
        assert skill["frontmatter"] == {"name": "pdf", "description": name}
        assert skill["resources"] == [{"uri": f"skill://{prefix}/{uri[len('skill://'):]}", "digest": sha(text), "size": len(text.encode())} for uri, text in files.items()]


@pytest.mark.asyncio
async def test_get_and_read_reach_only_the_connector_the_prefix_names(db, upstreams):
    listed = {skill["uri"]: skill for skill in (await listing(db, ALICE))["skills"]}
    for uri, skill in listed.items():
        got = await get(db, ALICE, uri)
        assert got == {"resultType": "complete", "skill": skill, "ttlMs": 60000 if "alpha" in uri else 30000, "cacheScope": "private"}
        for entry in skill["resources"]:
            result = await read(db, ALICE, entry["uri"])
            (content,) = result.contents
            data = content.text.encode()
            assert (content.uri, len(data), sha(content.text)) == (entry["uri"], entry["size"], entry["digest"])
    beta = await read(db, ALICE, "skill://beta-gw-b/pdf/references/forms.md")
    assert beta.contents[0].text == "# Forms (beta)\n"


@pytest.mark.asyncio
async def test_a_caller_in_another_team_sees_and_reaches_none_of_the_teams_skills(db, upstreams):
    assert (await listing(db, ZED))["skills"] == []
    assert [skill["uri"] for skill in (await listing(db, EVE))["skills"]] == ["skill://gamma-gw-c/pdf/SKILL.md"]
    for uri in ("skill://alpha-gw-a/pdf/SKILL.md", "skill://beta-gw-b/pdf/SKILL.md"):
        for caller in (EVE, ZED):
            with pytest.raises(MCPError) as denied:
                await get(db, caller, uri)
            assert (denied.value.error.code, denied.value.error.message) == (INVALID_PARAMS, f"Unknown skill: {uri}")
            assert await read(db, caller, uri.replace("SKILL.md", "references/forms.md")) is None
    assert {gateway_id for gateway_id, _ in upstreams} == {"gw-c"}


@pytest.mark.asyncio
async def test_a_skill_the_caller_cannot_reach_answers_like_one_that_does_not_exist(db, upstreams, monkeypatch):
    hide_gateway(monkeypatch, "gw-b")
    assert [skill["uri"] for skill in (await listing(db, ALICE))["skills"]] == ["skill://alpha-gw-a/pdf/SKILL.md"]
    for uri in ("skill://beta-gw-b/pdf/SKILL.md", "skill://alpha-gw-a/nope/SKILL.md", "skill://nobody/pdf/SKILL.md"):
        with pytest.raises(MCPError) as refused:
            await get(db, ALICE, uri)
        assert (refused.value.error.code, refused.value.error.message) == (INVALID_PARAMS, f"Unknown skill: {uri}")
    with pytest.raises(MCPError) as missing:
        await read(db, ALICE, "skill://alpha-gw-a/pdf/nope.md")
    assert (missing.value.error.code, missing.value.error.message) == (INVALID_PARAMS, "Unknown resource: skill://alpha-gw-a/pdf/nope.md")
    assert await read(db, ALICE, "skill://beta-gw-b/pdf/SKILL.md") is None  # the transport then answers as for any unknown resource
    assert "gw-b" not in {gateway_id for gateway_id, _ in upstreams}


@pytest.mark.asyncio
@pytest.mark.parametrize("app_only", [None, "t-alpha"])
@pytest.mark.parametrize("hidden", [None, "gw-a", "gw-b"])
@pytest.mark.parametrize("caller", [ALICE, EVE, ZED])
async def test_skill_connectors_are_the_skill_serving_connectors_of_the_tools_tools_list_shows(db, monkeypatch, app_only, hidden, caller):
    monkeypatch.setattr(settings, "mcpgateway_mcp_apps_enabled", True)
    if app_only:
        db.get(Tool, app_only).extension_metadata = APP_ONLY
        db.commit()
    if hidden:
        hide_gateway(monkeypatch, hidden)
    email, teams = caller
    page = await catalog.list_catalog_page(db, "tools/list", user_email=email, token_teams=teams)
    listed_slugs = {tool["name"].rsplit("-", 1)[0] for tool in page["tools"]}
    assert {gateway.slug for gateway in (await connectors_of(db, caller)).values()} == listed_slugs - {"plain"}


@pytest.mark.asyncio
async def test_a_connector_needs_the_extension_and_a_usable_tool(db):
    assert set(await connectors_of(db, ALICE)) == {"alpha-gw-a", "beta-gw-b"}  # not plain (no extension), not empty (no tool)
    db.get(Tool, "t-beta").enabled = False
    db.get(Gateway, "gw-a").gateway_mode = "direct_proxy"
    db.commit()
    assert await connectors_of(db, ALICE) == {}


@pytest.mark.asyncio
async def test_a_virtual_server_offers_the_skills_of_its_own_tools_connectors_only(db, upstreams):
    db.add(Server(id="srv", name="bundle", tools=[db.get(Tool, "t-beta")]))
    db.commit()
    assert [skill["uri"] for skill in (await listing(db, ALICE, server_id="srv"))["skills"]] == ["skill://beta-gw-b/pdf/SKILL.md"]


@pytest.mark.asyncio
async def test_a_prefix_is_the_connectors_slug_and_id_whoever_asks(db, monkeypatch):
    db.get(Gateway, "gw-b").slug = "alpha"
    db.commit()
    assert set(await connectors_of(db, ALICE)) == {"alpha-gw-a", "alpha-gw-b"}
    hide_gateway(monkeypatch, "gw-a")
    assert set(await connectors_of(db, ALICE)) == {"alpha-gw-b"}


@pytest.mark.asyncio
async def test_a_saved_uri_never_comes_to_name_another_connector(db, upstreams, monkeypatch):
    db.get(Gateway, "gw-b").slug = "alpha"  # two connectors the caller can see share a slug
    db.commit()
    saved = {skill["frontmatter"]["description"]: skill["uri"] for skill in (await listing(db, ALICE))["skills"]}
    hide_gateway(monkeypatch, "gw-a")  # the first one goes away
    with pytest.raises(MCPError) as refused:
        await get(db, ALICE, saved["alpha"])
    assert (refused.value.error.code, refused.value.error.message) == (INVALID_PARAMS, f"Unknown skill: {saved['alpha']}")
    assert await read(db, ALICE, saved["alpha"]) is None
    assert (await get(db, ALICE, saved["beta"]))["skill"]["frontmatter"]["description"] == "beta"


@pytest.mark.asyncio
async def test_a_connector_whose_only_tool_is_app_only_serves_no_skills(db, upstreams, monkeypatch):
    monkeypatch.setattr(settings, "mcpgateway_mcp_apps_enabled", True)
    saved = {skill["frontmatter"]["description"]: skill["uri"] for skill in (await listing(db, ALICE))["skills"]}
    db.get(Tool, "t-beta").extension_metadata = APP_ONLY
    db.commit()
    assert [skill["frontmatter"]["description"] for skill in (await listing(db, ALICE))["skills"]] == ["alpha"]
    with pytest.raises(MCPError) as refused:
        await get(db, ALICE, saved["beta"])
    assert refused.value.error.code == INVALID_PARAMS


@pytest.mark.asyncio
async def test_a_login_slower_than_the_deadline_leaves_only_that_connector_out(db, upstreams, monkeypatch):
    monkeypatch.setattr(settings, "health_check_timeout", 1)
    stored_login = skills._login  # pylint: disable=protected-access

    async def login(gateway, user_email, token_teams):
        if gateway.id == "gw-b":
            await asyncio.sleep(30)  # a token endpoint that hangs
        return await stored_login(gateway, user_email, token_teams)

    monkeypatch.setattr(skills, "_login", login)
    started = time.monotonic()
    result = await listing(db, ALICE)
    assert [skill["frontmatter"]["description"] for skill in result["skills"]] == ["alpha"]
    assert time.monotonic() - started < 10


@pytest.mark.asyncio
@pytest.mark.parametrize("pages", [20, 21])
async def test_a_connector_with_more_pages_than_the_cap_is_left_out_whole(db, upstreams, monkeypatch, pages):
    warnings = []
    monkeypatch.setattr(skills.logger, "warning", lambda message, *args: warnings.append(message % args))
    db.get(Gateway, "gw-b").url = f"https://paged-{pages}.example/mcp"
    db.commit()
    result = await listing(db, ALICE)
    names = [skill["frontmatter"]["name"] for skill in result["skills"]]  # alpha's skill is pdf; the paged ones are s1, s2, ...
    assert names == ["pdf"] + ([f"s{page}" for page in range(1, 21)] if pages == 20 else [])
    assert any("after 20 pages" in warning for warning in warnings) == (pages == 21)


@pytest.mark.asyncio
async def test_one_upstream_failing_leaves_the_others_listed(db, upstreams):
    db.get(Gateway, "gw-b").url = "https://down.example/mcp"
    db.commit()
    result = await listing(db, ALICE)
    assert [skill["uri"] for skill in result["skills"]] == ["skill://alpha-gw-a/pdf/SKILL.md"]
    assert result["ttlMs"] == 60000
    with pytest.raises(MCPError) as failed:
        await get(db, ALICE, "skill://beta-gw-b/pdf/SKILL.md")
    assert failed.value.error.code != INVALID_PARAMS


@pytest.mark.asyncio
async def test_the_upstream_gets_only_the_gateways_stored_login(db, upstreams):
    db.get(Gateway, "gw-a").auth_type = "bearer"
    db.get(Gateway, "gw-a").auth_value = {"Authorization": "Bearer stored-key"}
    db.commit()
    await listing(db, ALICE)
    assert sorted(upstreams) == [("gw-a", {"Authorization": "Bearer stored-key"}), ("gw-b", {})]


@pytest.mark.asyncio
async def test_a_per_person_sign_in_is_used_and_without_one_the_connector_is_left_out(db, upstreams, monkeypatch):
    gateway = db.get(Gateway, "gw-b")
    gateway.auth_type, gateway.oauth_config = "oauth", {"grant_type": "authorization_code"}
    db.commit()

    class Storage:
        def __init__(self, _db, user_context):
            self.user = user_context["email"]

        async def get_user_token(self, gateway_id, email):
            assert email == self.user
            return "alice-token" if (gateway_id, email) == ("gw-b", ALICE[0]) else None

    @contextmanager
    def session():
        yield db

    monkeypatch.setattr(skills, "TokenStorageService", Storage)
    monkeypatch.setattr(skills, "fresh_db_session", session)
    monkeypatch.setattr(skills, "build_token_user_context", lambda _db, email, teams: {"email": email, "teams": teams})

    bob = ("bob@a.example", ["team-a"])
    assert [skill["uri"] for skill in (await listing(db, bob))["skills"]] == ["skill://alpha-gw-a/pdf/SKILL.md"]
    with pytest.raises(MCPError) as refused:
        await get(db, bob, "skill://beta-gw-b/pdf/SKILL.md")
    assert (refused.value.error.code, refused.value.error.message) == (INVALID_PARAMS, "Unknown skill: skill://beta-gw-b/pdf/SKILL.md")
    assert len((await listing(db, ALICE))["skills"]) == 2
    assert ("gw-b", {"Authorization": "Bearer alice-token"}) in upstreams


# --- transport: the flag, the capability, the handlers and resources/read ---


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("protocol_version", ["2026-07-28", "2025-11-25", None])
def test_the_capability_is_advertised_only_with_the_flag_on_and_a_modern_protocol(monkeypatch, enabled, protocol_version):
    monkeypatch.setattr(settings, "mcp_skills_enabled", enabled)
    extensions = tr.mcp_app.get_capabilities(protocol_version=protocol_version).extensions or {}
    assert (skills.SKILLS_EXTENSION in extensions) == (enabled and protocol_version == "2026-07-28")


def test_with_the_flag_off_skills_methods_stay_unknown():
    assert settings.mcp_skills_enabled is False
    assert "skills/list" not in tr.mcp_app._request_handlers  # pylint: disable=protected-access
    assert "skills/get" not in tr.mcp_app._request_handlers  # pylint: disable=protected-access


@pytest.fixture
def transport(db, upstreams, monkeypatch):
    """The transport reading the test database as Alice, with no auth middleware in front."""

    @asynccontextmanager
    async def get_db():
        yield db

    caller = {"email": ALICE[0], "teams": ALICE[1]}
    monkeypatch.setattr(tr, "get_db", get_db)
    monkeypatch.setattr(tr, "_get_request_context_or_default", AsyncMock(side_effect=lambda: (None, {}, caller)))
    monkeypatch.setattr(tr, "_check_server_oauth_enforcement", AsyncMock())
    return caller


@pytest.mark.asyncio
async def test_with_the_flag_off_resources_read_never_looks_for_skills(transport, monkeypatch):
    monkeypatch.setattr(settings, "mcp_skills_enabled", False)
    monkeypatch.setattr(tr, "read_skill_file", AsyncMock(side_effect=AssertionError("flag off")))
    monkeypatch.setattr(tr.resource_service, "read_resource", AsyncMock(return_value=TextResourceContents(uri="skill://alpha-gw-a/pdf/SKILL.md", text="from the catalog")))
    result = await tr._adapt_read_resource(None, SimpleNamespace(uri="skill://alpha-gw-a/pdf/SKILL.md"))  # pylint: disable=protected-access
    assert result.contents[0].text == "from the catalog"
    assert tr.resource_service.read_resource.await_args.kwargs["resource_uri"] == "skill://alpha-gw-a/pdf/SKILL.md"


@pytest.mark.asyncio
async def test_resources_read_on_a_prefixed_uri_reads_the_skill_file_and_anything_else_reads_the_catalog(transport, monkeypatch):
    monkeypatch.setattr(settings, "mcp_skills_enabled", True)
    catalog_read = AsyncMock(return_value=TextResourceContents(uri="x", text="from the catalog"))
    monkeypatch.setattr(tr.resource_service, "read_resource", catalog_read)

    result = await tr._adapt_read_resource(None, SimpleNamespace(uri="skill://beta-gw-b/pdf/SKILL.md"))  # pylint: disable=protected-access
    (content,) = result.contents
    assert (content.uri, content.text, result.cache_scope) == ("skill://beta-gw-b/pdf/SKILL.md", UPSTREAMS["https://b.example/mcp"][1]["skill://pdf/SKILL.md"], "private")
    catalog_read.assert_not_awaited()

    for uri in ("skill://pdf/SKILL.md", "skill://gamma-gw-c/pdf/SKILL.md", "file:///notes.md"):
        result = await tr._adapt_read_resource(None, SimpleNamespace(uri=uri))  # pylint: disable=protected-access
        assert result.contents[0].text == "from the catalog"
        assert catalog_read.await_args.kwargs["resource_uri"] == uri


@pytest.mark.asyncio
async def test_the_skills_handlers_answer_for_the_caller(transport):
    listed = await tr._adapt_list_skills(None, None)  # pylint: disable=protected-access
    assert [skill["uri"] for skill in listed["skills"]] == ["skill://alpha-gw-a/pdf/SKILL.md", "skill://beta-gw-b/pdf/SKILL.md"]
    got = await tr._adapt_get_skill(None, tr._SkillParams(uri="skill://beta-gw-b/pdf/SKILL.md"))  # pylint: disable=protected-access
    assert got["skill"] == listed["skills"][1]
    transport.update(email=EVE[0], teams=EVE[1])
    with pytest.raises(MCPError) as refused:
        await tr._adapt_get_skill(None, tr._SkillParams(uri="skill://beta-gw-b/pdf/SKILL.md"))  # pylint: disable=protected-access
    assert refused.value.error.code == INVALID_PARAMS


@pytest.mark.asyncio
async def test_a_token_without_resources_read_may_not_list_skills(transport):
    transport.update(is_authenticated=True, scoped_permissions=["tools.read"])
    with pytest.raises(PermissionError):
        await tr._adapt_list_skills(None, None)  # pylint: disable=protected-access
