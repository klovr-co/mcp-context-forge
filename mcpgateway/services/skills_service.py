# -*- coding: utf-8 -*-
"""Location: ./mcpgateway/services/skills_service.py
Copyright contributors to the MCP-CONTEXT-FORGE project
SPDX-License-Identifier: Apache-2.0

Skills over MCP (extension ``io.modelcontextprotocol/skills``), passed through from upstream servers.

The gateway serves no skills of its own. ``skills/list`` merges the lists of the upstream servers a
caller may use, and ``skills/get`` and ``resources/read`` on a skill URI go to the one upstream that
serves it. An upstream's skill URIs get a prefix made of its gateway slug and id: ``skill://<path>``
becomes ``skill://<slug>-<gateway id>/<path>``. So two upstreams serving the same skill path stay apart,
and a URI names one upstream for good, whoever asks and whatever else they can see.

A caller may use an upstream's skills only while it may list at least one of that upstream's tools,
through the visibility query and the ``tool_list`` plugins that ``tools/list`` runs. A URI of any other
upstream is answered like a skill that does not exist. Nothing from the caller's request reaches the
upstream: the call carries only the gateway's own stored login for that upstream and caller.
"""

# Standard
import asyncio
from contextlib import asynccontextmanager
import logging
from typing import Any, AsyncIterator, Optional

# Third-Party
from mcp import Client
from mcp.shared.exceptions import MCPError
import mcp_types as types
from pydantic import TypeAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session

# First-Party
from mcpgateway.common.validators import SecurityValidator
from mcpgateway.config import settings
from mcpgateway.db import fresh_db_session, Gateway, server_tool_association, Tool
from mcpgateway.plugins.tool_list import filter_listed_tools
from mcpgateway.services.mcp_apps import filter_model_visible_tools
from mcpgateway.services.oauth_manager import OAuthManager
from mcpgateway.services.token_storage_service import build_token_user_context, TokenStorageService
from mcpgateway.services.tool_service import ToolService
from mcpgateway.utils.mcp_proxy_client import mcp_proxy_client
from mcpgateway.utils.services_auth import decode_auth

logger = logging.getLogger(__name__)

SKILLS_EXTENSION = "io.modelcontextprotocol/skills"
SCHEME = "skill://"
_MAX_PAGES = 20
_ANY = TypeAdapter(dict[str, Any])


class _Request(types.Request[dict[str, Any] | None, str]):
    """A request for a method the SDK has no type for."""


class _NoLogin(Exception):
    """The gateway holds no login it may use for this upstream and caller."""


class _TooManyPages(Exception):
    """The upstream's skills/list still had a cursor after ``_MAX_PAGES`` pages."""


def prefix_uri(prefix: str, uri: str) -> str:
    """Put ``prefix`` in front of a skill URI's path. Other schemes are left as they are.

    Args:
        prefix: The upstream's prefix.
        uri: A URI as the upstream gave it.

    Returns:
        The URI as the gateway lists it.

    Examples:
        >>> prefix_uri("docs", "skill://acme/refunds/SKILL.md")
        'skill://docs/acme/refunds/SKILL.md'
        >>> prefix_uri("docs", "file:///SKILL.md")
        'file:///SKILL.md'
    """
    return f"{SCHEME}{prefix}/{uri[len(SCHEME):]}" if uri.startswith(SCHEME) else uri


def connector_prefix(gateway: Gateway) -> str:
    """The prefix of an upstream's skill URIs: its slug and id, so it depends on that upstream alone.

    Args:
        gateway: The upstream.

    Returns:
        ``<slug>-<gateway id>``.
    """
    return f"{gateway.slug}-{gateway.id}"


def split_uri(uri: str) -> Optional[tuple[str, str]]:
    """Split a gateway skill URI into its prefix and the upstream's own URI.

    Args:
        uri: A URI as a client sent it.

    Returns:
        ``(prefix, upstream URI)``, or None when the URI is not a prefixed skill URI.

    Examples:
        >>> split_uri("skill://docs/acme/refunds/SKILL.md")
        ('docs', 'skill://acme/refunds/SKILL.md')
        >>> split_uri("skill://docs") is None, split_uri("skill:///SKILL.md") is None, split_uri("file:///a") is None
        (True, True, True)
    """
    if not uri.startswith(SCHEME):
        return None
    prefix, _, path = uri[len(SCHEME) :].partition("/")
    return (prefix, SCHEME + path) if prefix and path else None


def _unknown_skill(uri: str) -> MCPError:
    """The answer for a skill the caller can't reach, whether it exists or not.

    Args:
        uri: The URI as the client sent it.

    Returns:
        An INVALID_PARAMS error.
    """
    return MCPError(code=types.INVALID_PARAMS, message=f"Unknown skill: {uri}")


def _unknown_resource(uri: str) -> MCPError:
    """The answer for a skill file the caller can't reach, the same as for any unknown resource.

    Args:
        uri: The URI as the client sent it.

    Returns:
        An INVALID_PARAMS error.
    """
    return MCPError(code=types.INVALID_PARAMS, message=f"Unknown resource: {uri}")


def _serves_skills(gateway: Gateway) -> bool:
    """Whether the upstream declared the skills extension and is reached by URL.

    Args:
        gateway: A gateway row.

    Returns:
        True for a streamable HTTP or SSE upstream, in cache mode, whose stored capabilities declare the extension.
    """
    capabilities = gateway.capabilities if isinstance(gateway.capabilities, dict) else {}
    extensions = capabilities.get("extensions")
    return isinstance(extensions, dict) and SKILLS_EXTENSION in extensions and str(gateway.transport).upper() in ("STREAMABLEHTTP", "SSE") and gateway.gateway_mode != "direct_proxy"


async def skill_connectors(db: Session, *, server_id: Optional[str], user_email: Optional[str], token_teams: Optional[list[str]]) -> dict[str, Gateway]:
    """The upstreams whose skills this caller may use, by prefix.

    An upstream qualifies when it serves skills and the caller may list at least one of its tools:
    the same visibility query, server scope, ``tool_list`` plugins and model-facing filter (no app-only
    tools) as ``tools/list``.

    Args:
        db: Database session.
        server_id: Virtual server the request is scoped to, or None.
        user_email: The caller's email.
        token_teams: The caller's token teams (None is admin bypass, [] public only).

    Returns:
        Gateway rows by ``connector_prefix``.
    """
    serving = [gateway for gateway in db.execute(select(Gateway).where(Gateway.enabled.is_(True)).order_by(Gateway.id)).scalars() if _serves_skills(gateway)]
    if not serving:
        return {}
    query = select(Tool).where(Tool.enabled.is_(True), Tool.gateway_id.in_([gateway.id for gateway in serving]))
    if server_id:
        query = query.join(server_tool_association, Tool.id == server_tool_association.c.tool_id).where(server_tool_association.c.server_id == server_id)
    query = await ToolService()._apply_access_control(query, db, user_email, token_teams)  # pylint: disable=protected-access
    tools = db.execute(query.order_by(Tool.id)).scalars().all()
    usable = {tool.gateway_id for tool in filter_model_visible_tools(await filter_listed_tools(tools, server_id=server_id, user_email=user_email))}
    return {connector_prefix(gateway): gateway for gateway in serving if gateway.id in usable}


async def _login(gateway: Gateway, user_email: Optional[str], token_teams: Optional[list[str]]) -> dict[str, str]:
    """Headers of the gateway's own stored login for this upstream and caller.

    Args:
        gateway: The upstream.
        user_email: The caller's email.
        token_teams: The caller's token teams.

    Returns:
        The headers to send.

    Raises:
        _NoLogin: For a per-person sign-in the caller has not made, and for logins this path doesn't hold
            (token exchange, which would forward the caller's own token, and query-parameter keys).
    """
    oauth = gateway.oauth_config if isinstance(gateway.oauth_config, dict) else None
    if gateway.auth_type == "oauth" and oauth:
        grant = oauth.get("grant_type", "client_credentials")
        if grant == "authorization_code" and user_email:
            with fresh_db_session() as db:
                storage = TokenStorageService(db, user_context=build_token_user_context(db, user_email, token_teams))
                token = await storage.get_user_token(gateway.id, user_email)
        elif grant == "client_credentials":
            token = await OAuthManager().get_access_token(oauth, ca_certificate=gateway.ca_certificate, client_cert=gateway.client_cert, client_key=gateway.client_key)
        else:
            token = None
        if not token:
            raise _NoLogin
        return {"Authorization": f"Bearer {token}"}
    if gateway.auth_type == "query_param":
        raise _NoLogin
    stored = decode_auth(gateway.auth_value) if isinstance(gateway.auth_value, str) else (gateway.auth_value or {})
    return {str(name): SecurityValidator.sanitize_credential_value(str(value)) for name, value in stored.items()}


@asynccontextmanager
async def _connect(gateway: Gateway, headers: dict[str, str]) -> AsyncIterator[Client]:
    """Open an MCP client session to the upstream.

    Args:
        gateway: The upstream.
        headers: Login headers.

    Yields:
        The connected client.
    """
    transport = "sse" if str(gateway.transport).upper() == "SSE" else "streamablehttp"
    async with mcp_proxy_client(gateway.url, headers, timeout=settings.health_check_timeout, transport=transport) as client:
        yield client


async def _list_all(client: Client) -> dict[str, Any]:
    """Every page of the upstream's ``skills/list``.

    Args:
        client: The connected client.

    Returns:
        ``{"skills": [...], "ttlMs": <the shortest the pages gave>}``.

    Raises:
        _TooManyPages: When a cursor is still set after ``_MAX_PAGES`` pages: never a cut list.
    """
    skills: list[Any] = []
    ttls: list[Any] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        page = await client.session.send_request(_Request(method="skills/list", params={"cursor": cursor} if cursor else {}), _ANY)
        skills.extend(page.get("skills") or [])
        ttls.append(page.get("ttlMs"))
        cursor = page.get("nextCursor")
        if not cursor:
            return {"skills": skills, "ttlMs": min(ttl if isinstance(ttl, int) and ttl > 0 else 0 for ttl in ttls)}
    raise _TooManyPages


async def _upstream(gateway: Gateway, user_email: Optional[str], token_teams: Optional[list[str]], method: str, params: dict[str, Any]) -> Any:
    """Send one request to the upstream, with the gateway's login and nothing of the caller's request.

    Getting the login and the request share one deadline, ``health_check_timeout``.

    Args:
        gateway: The upstream.
        user_email: The caller's email.
        token_teams: The caller's token teams.
        method: ``skills/list``, ``skills/get`` or ``resources/read``.
        params: Request params.

    Returns:
        The result: a dict, or the SDK's ``ReadResourceResult`` for ``resources/read``.

    Raises:
        MCPError: The upstream's error answer.
        _TooManyPages: From ``_list_all``.
    """
    async with asyncio.timeout(settings.health_check_timeout):
        headers = await _login(gateway, user_email, token_teams)
        async with _connect(gateway, headers) as client:
            try:  # caught here: an error leaving the client's block arrives wrapped in an exception group
                if method == "skills/list":
                    return await _list_all(client)
                if method == "resources/read":
                    return await client.read_resource(params["uri"])
                return await client.session.send_request(_Request(method=method, params=params), _ANY)
            except (MCPError, _TooManyPages) as exc:
                error = exc
    raise error


def _rewrite(prefix: str, skill: Any) -> Optional[dict[str, Any]]:
    """An upstream's skill entry as the gateway lists it: its URI and every manifest URI prefixed, all else unchanged.

    Args:
        prefix: The upstream's prefix.
        skill: The entry as the upstream sent it.

    Returns:
        The rewritten entry, or None for an entry without a skill URI.
    """
    uri = skill.get("uri") if isinstance(skill, dict) else None
    if not isinstance(uri, str) or not uri.startswith(SCHEME) or uri == SCHEME:
        return None
    resources = skill.get("resources")
    if isinstance(resources, list):
        resources = [{**entry, "uri": prefix_uri(prefix, entry["uri"])} if isinstance(entry, dict) and isinstance(entry.get("uri"), str) else entry for entry in resources]
    return {**skill, "uri": prefix_uri(prefix, uri), "resources": resources}


async def list_skills(connectors: dict[str, Gateway], *, user_email: Optional[str], token_teams: Optional[list[str]]) -> dict[str, Any]:
    """``skills/list``: every connector's skills, fetched live and concurrently, in one page.

    An upstream that fails or holds no login for the caller is left out and logged.

    Args:
        connectors: The caller's connectors by prefix (``skill_connectors``).
        user_email: The caller's email.
        token_teams: The caller's token teams.

    Returns:
        The ``skills/list`` result. ``ttlMs`` is the shortest the upstreams gave; ``cacheScope`` is private.
    """

    async def one(prefix: str, gateway: Gateway) -> Optional[dict[str, Any]]:
        try:
            return await _upstream(gateway, user_email, token_teams, "skills/list", {})
        except _NoLogin:
            logger.info("skills/list: no login for gateway %s; its skills are left out", gateway.id)
        except _TooManyPages:
            logger.warning("skills/list: gateway %s (%s) still had more skills after %d pages; its skills are left out", gateway.id, prefix, _MAX_PAGES)
        except Exception as exc:  # noqa: BLE001  one upstream failing leaves the others listed
            logger.warning("skills/list: gateway %s (%s) failed: %s; its skills are left out", gateway.id, prefix, type(exc).__name__)
        return None

    answers = await asyncio.gather(*(one(prefix, gateway) for prefix, gateway in connectors.items()))
    skills: list[dict[str, Any]] = []
    ttls: list[int] = []
    for prefix, answer in zip(connectors, answers):
        if answer:
            skills += [entry for entry in (_rewrite(prefix, skill) for skill in answer["skills"]) if entry]
            ttls.append(answer["ttlMs"])
    return {"resultType": "complete", "skills": skills, "ttlMs": min(ttls, default=0), "cacheScope": "private"}


async def get_skill(connectors: dict[str, Gateway], uri: str, *, user_email: Optional[str], token_teams: Optional[list[str]]) -> dict[str, Any]:
    """``skills/get`` on a prefixed URI, answered by the connector the prefix names.

    Args:
        connectors: The caller's connectors by prefix.
        uri: The skill URI as the client sent it.
        user_email: The caller's email.
        token_teams: The caller's token teams.

    Returns:
        The ``skills/get`` result.

    Raises:
        MCPError: INVALID_PARAMS (``_unknown_skill``) for any skill the caller can't reach; INTERNAL_ERROR when the upstream fails.
    """
    parts = split_uri(uri)
    gateway = connectors.get(parts[0]) if parts else None
    if gateway is None:
        raise _unknown_skill(uri)
    try:
        answer = await _upstream(gateway, user_email, token_teams, "skills/get", {"uri": parts[1]})
    except _NoLogin:
        raise _unknown_skill(uri) from None
    except MCPError as exc:
        if exc.error.code == types.INVALID_PARAMS:
            raise _unknown_skill(uri) from None
        raise
    except Exception as exc:
        logger.warning("skills/get: gateway %s failed: %s", gateway.id, type(exc).__name__)
        raise MCPError(code=types.INTERNAL_ERROR, message=f"The server of {uri} did not answer") from None
    skill = _rewrite(parts[0], answer.get("skill"))
    if skill is None:
        raise MCPError(code=types.INTERNAL_ERROR, message=f"The server of {uri} answered without a skill")
    ttl = answer.get("ttlMs")
    return {"resultType": "complete", "skill": skill, "ttlMs": ttl if isinstance(ttl, int) and ttl > 0 else 0, "cacheScope": "private"}


async def read_skill_file(connectors: dict[str, Gateway], uri: str, *, user_email: Optional[str], token_teams: Optional[list[str]]) -> Optional[types.ReadResourceResult]:
    """``resources/read`` on a prefixed skill URI, read from the connector the prefix names.

    Args:
        connectors: The caller's connectors by prefix.
        uri: The URI as the client sent it.
        user_email: The caller's email.
        token_teams: The caller's token teams.

    Returns:
        The upstream's result with every content URI prefixed, or None when no connector of the caller's has that prefix.

    Raises:
        MCPError: INVALID_PARAMS (``_unknown_resource``) when the upstream has no such file or the caller no login;
            INTERNAL_ERROR when the upstream fails.
    """
    parts = split_uri(uri)
    gateway = connectors.get(parts[0]) if parts else None
    if gateway is None:
        return None
    try:
        result = await _upstream(gateway, user_email, token_teams, "resources/read", {"uri": parts[1]})
    except _NoLogin:
        raise _unknown_resource(uri) from None
    except MCPError as exc:
        if exc.error.code == types.INVALID_PARAMS:
            raise _unknown_resource(uri) from None
        raise
    except Exception as exc:
        logger.warning("resources/read: gateway %s failed on a skill file: %s", gateway.id, type(exc).__name__)
        raise MCPError(code=types.INTERNAL_ERROR, message=f"The server of {uri} did not answer") from None
    contents = [content.model_copy(update={"uri": prefix_uri(parts[0], str(content.uri))}) for content in result.contents]
    return result.model_copy(update={"contents": contents})
