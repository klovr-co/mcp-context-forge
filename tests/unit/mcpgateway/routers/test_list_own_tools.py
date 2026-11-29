# -*- coding: utf-8 -*-
"""GET /oauth/own-tools/{gateway_id}: the tools the caller's own login reaches, listed live and saved nowhere.

Real oauth_tokens and tools rows on a real session. The upstream is a fake at the network seam
(``connect_to_streamablehttp_server``) that answers by the bearer token it is sent, so two people
signed in as different accounts reach different tools, and the gateway's one saved list is checked
to stay untouched.
"""

# Standard
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
import uuid

# Third-Party
from fastapi import HTTPException, Request
import httpx2
import pytest
from sqlalchemy import func, select

# First-Party
from mcpgateway.db import EmailUser, Gateway, OAuthToken, Tool
from mcpgateway.routers import oauth_router as router_module
from mcpgateway.routers.oauth_router import list_own_tools, oauth_router
from mcpgateway.services.gateway_service import GatewayService
from mcpgateway.services.oauth_manager import OAuthError, OAuthInvalidGrantError


class _AttrDict(dict):
    """``@require_permission`` needs a real dict (the runtime type); the router also reads attributes."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def _user(email):
    return _AttrDict(email=email, full_name=email, is_active=True, is_admin=False)


READ = {"name": "search_screens", "description": "Find screens", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}
WRITE = {"name": "save_content", "description": "Save to a collection", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}}
# What each upstream account reaches: the free account lists less than the paid one.
ACCOUNTS = {"alice-token": [READ], "bob-token": [READ, WRITE], "renewed-token": [READ]}


class Upstream:
    """Answers tools/list for the bearer token it gets, as a server would for each account."""

    def __init__(self, failure=None, hang=False):
        self.failure, self.hang, self.tokens = failure, hang, []

    async def connect(self, service, url, authentication=None, **kwargs):
        self.tokens.append((authentication or {}).get("Authorization"))
        self.kwargs = kwargs
        if self.hang:
            await asyncio.sleep(5)
        if self.failure is not None:
            raise self.failure
        raw = [dict(t) for t in ACCOUNTS.get((authentication or {}).get("Authorization", "").removeprefix("Bearer "), [])]
        tools, errors = service._validate_tools(raw)  # pylint: disable=protected-access
        return {"tools": {}}, tools, [], [], errors, None


@pytest.fixture
def upstream():
    fake = Upstream()

    async def connect(service, url, authentication=None, **kwargs):
        return await fake.connect(service, url, authentication, **kwargs)

    with patch.object(GatewayService, "connect_to_streamablehttp_server", new=connect):
        yield fake


@pytest.fixture
def request_():
    request = Mock(spec=Request)
    request.url = Mock()
    request.url.scheme = "https"
    request.url.netloc = "gateway.example.com"
    request.scope = {"root_path": ""}
    request.state = SimpleNamespace(token_teams=["team-1"])
    return request


@pytest.fixture
def stored(test_db):
    """A per-person sign-in gateway, with logins for alice and bob (different upstream accounts) and none for carol,
    and one tool the gateway saved earlier."""
    gateway_id = uuid.uuid4().hex
    tag = gateway_id[:6]
    alice, bob, carol = (f"{who}-{tag}@example.com" for who in ("alice", "bob", "carol"))
    for email in (alice, bob, carol):
        test_db.add(EmailUser(email=email, password_hash="x", full_name=email))  # pragma: allowlist secret
    test_db.add(
        Gateway(
            id=gateway_id,
            name=f"gw-{tag}",
            slug=f"gw-{tag}",
            url=f"https://mcp.example.com/{gateway_id}",
            description="synthetic",
            transport="STREAMABLEHTTP",
            capabilities={},
            enabled=True,
            reachable=True,
            auth_type="oauth",
            oauth_config={"grant_type": "authorization_code", "client_id": "c", "token_url": "https://auth.example.com/token"},
            visibility="public",
        )
    )
    test_db.commit()
    test_db.add(
        Tool(
            original_name="saved_earlier",
            custom_name="saved_earlier",
            custom_name_slug="saved-earlier",
            integration_type="MCP",
            request_type="STREAMABLEHTTP",
            url=f"https://mcp.example.com/{gateway_id}",
            gateway_id=gateway_id,
            input_schema={"type": "object"},
        )
    )
    test_db.add(OAuthToken(gateway_id=gateway_id, user_id="up-alice", app_user_email=alice, access_token="alice-token"))
    test_db.add(OAuthToken(gateway_id=gateway_id, user_id="up-bob", app_user_email=bob, access_token="bob-token"))
    test_db.commit()
    return SimpleNamespace(gateway_id=gateway_id, alice=alice, bob=bob, carol=carol)


def _saved_tools(db, gateway_id):
    return sorted(db.execute(select(Tool.original_name).where(Tool.gateway_id == gateway_id)).scalars())


def _logins(db, gateway_id):
    return sorted(db.execute(select(OAuthToken.app_user_email).where(OAuthToken.gateway_id == gateway_id)).scalars())


def _expire(db, gateway_id, email, refresh_token):
    row = db.execute(select(OAuthToken).where(OAuthToken.gateway_id == gateway_id, OAuthToken.app_user_email == email)).scalar_one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
    row.refresh_token = refresh_token
    db.commit()


async def _ask(db, request_, gateway_id, email):
    return await list_own_tools(gateway_id, request_, current_user=_user(email), db=db)


def _status_error(status, headers=None):
    request = httpx2.Request("POST", "https://mcp.example.com/mcp")
    response = httpx2.Response(status, headers=headers or {}, request=request)
    return httpx2.HTTPStatusError(f"{status}", request=request, response=response)


def test_route_is_get_oauth_own_tools_gateway_id():
    routes = [(r.path, sorted(r.methods)) for r in oauth_router.routes if getattr(r, "endpoint", None) is list_own_tools]
    assert routes == [("/oauth/own-tools/{gateway_id}", ["GET"])]


def test_token_scoping_reads_no_resource_id_in_the_path():
    """A team-scoped token reaches the route: token scoping looks up no tool, server or gateway named in its path.
    Under /oauth/tools/<gateway id> it took the gateway id for a tool id and refused every such token."""
    # First-Party
    from mcpgateway.middleware.token_scoping import _RESOURCE_PATTERNS

    gateway_id = "400b7d4baec4426fb066af8723276e97"
    assert [kind for pattern, kind in _RESOURCE_PATTERNS if pattern.search(f"/oauth/own-tools/{gateway_id}")] == []
    assert [kind for pattern, kind in _RESOURCE_PATTERNS if pattern.search(f"/oauth/tools/{gateway_id}")] == ["tool"]


@pytest.mark.asyncio
async def test_lists_the_callers_own_tools_and_saves_nothing(test_db, request_, stored, upstream):
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)

    assert answer["gateway_id"] == stored.gateway_id
    assert answer["status"] == "ok"
    assert answer["skipped"] == 0
    assert [(t["name"], t["description"], t["annotations"].get("readOnlyHint")) for t in answer["tools"]] == [("search_screens", "Find screens", True)]
    assert answer["login_updated_at"]
    assert upstream.tokens == ["Bearer alice-token"]
    assert upstream.kwargs == {"include_prompts": False, "include_resources": False}
    assert _saved_tools(test_db, stored.gateway_id) == ["saved_earlier"]


@pytest.mark.asyncio
async def test_two_accounts_on_one_gateway_get_their_own_lists(test_db, request_, stored, upstream):
    alice = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    bob = await _ask(test_db, request_, stored.gateway_id, stored.bob)

    assert [t["name"] for t in alice["tools"]] == ["search_screens"]
    assert sorted(t["name"] for t in bob["tools"]) == ["save_content", "search_screens"]
    assert upstream.tokens == ["Bearer alice-token", "Bearer bob-token"]
    assert _saved_tools(test_db, stored.gateway_id) == ["saved_earlier"]


@pytest.mark.asyncio
async def test_no_stored_login_needs_sign_in_without_calling_the_upstream(test_db, request_, stored, upstream):
    answer = await _ask(test_db, request_, stored.gateway_id, stored.carol)
    assert answer == {"gateway_id": stored.gateway_id, "status": "needs_sign_in", "reason": "missing"}
    assert upstream.tokens == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        _status_error(401),
        _status_error(403, {"www-authenticate": 'Bearer error="invalid_token", error_description="revoked"'}),
        BaseExceptionGroup("task group", [_status_error(401)]),
    ],
    ids=["401", "403-invalid-token", "wrapped-401"],
)
async def test_a_login_the_upstream_refuses_needs_sign_in_and_stays_stored(test_db, request_, stored, upstream, failure):
    upstream.failure = failure
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("needs_sign_in", "rejected")
    assert _logins(test_db, stored.gateway_id) == sorted([stored.alice, stored.bob])
    assert _saved_tools(test_db, stored.gateway_id) == ["saved_earlier"]


@pytest.mark.asyncio
async def test_a_plain_403_is_no_answer_not_a_bad_login(test_db, request_, stored, upstream):
    upstream.failure = _status_error(403)
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"], answer["upstream_status"]) == ("no_answer", "refused", 403)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (httpx2.ConnectError("connection refused"), "unreachable"),
        (_status_error(502), "refused"),
        (RuntimeError("not MCP"), "error"),
    ],
    ids=["unreachable", "502", "other"],
)
async def test_an_upstream_that_does_not_answer_never_blames_the_login(test_db, request_, stored, upstream, failure, reason):
    upstream.failure = failure
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("no_answer", reason)
    assert _logins(test_db, stored.gateway_id) == sorted([stored.alice, stored.bob])


@pytest.mark.asyncio
async def test_a_slow_upstream_is_a_timeout(test_db, request_, stored, upstream):
    upstream.hang = True
    with patch.object(router_module, "OWN_TOOLS_TIMEOUT_SECONDS", 0.05):
        answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("no_answer", "timeout")


@pytest.mark.asyncio
async def test_an_expired_login_is_renewed_first_and_the_new_token_lists(test_db, request_, stored, upstream):
    _expire(test_db, stored.gateway_id, stored.alice, "alice-refresh")
    refresh = AsyncMock(return_value={"access_token": "renewed-token", "expires_in": 3600})
    with patch("mcpgateway.services.token_backends.db_backend.OAuthManager.refresh_token", new=refresh):
        answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert answer["status"] == "ok"
    assert upstream.tokens == ["Bearer renewed-token"]
    assert refresh.await_args.args[0] == "alice-refresh"


@pytest.mark.asyncio
async def test_a_refresh_token_the_connector_refuses_needs_sign_in(test_db, request_, stored, upstream):
    _expire(test_db, stored.gateway_id, stored.alice, "alice-refresh")
    refused = AsyncMock(side_effect=OAuthInvalidGrantError("invalid_grant"))
    with patch("mcpgateway.services.token_backends.db_backend.OAuthManager.refresh_token", new=refused):
        answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("needs_sign_in", "expired")
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_an_expired_login_with_nothing_to_renew_it_needs_sign_in(test_db, request_, stored, upstream):
    _expire(test_db, stored.gateway_id, stored.alice, None)
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("needs_sign_in", "expired")
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_a_renewal_that_fails_for_a_moment_keeps_the_login_and_blames_nothing(test_db, request_, stored, upstream):
    _expire(test_db, stored.gateway_id, stored.alice, "alice-refresh")
    down = AsyncMock(side_effect=OAuthError("token endpoint timed out"))
    with patch("mcpgateway.services.token_backends.db_backend.OAuthManager.refresh_token", new=down):
        answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("no_answer", "refresh_failed")
    assert _logins(test_db, stored.gateway_id) == sorted([stored.alice, stored.bob])
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_a_token_the_gateway_would_not_forward_is_not_sent(test_db, request_, stored, upstream):
    blocked = SimpleNamespace(blocking_errors=["audience mismatch"], warnings=[])
    with patch("mcpgateway.services.token_validation_service.validate_oauth_token_claims", return_value=blocked):
        answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert (answer["status"], answer["reason"]) == ("no_answer", "blocked")
    assert upstream.tokens == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("auth_type", "oauth_config"),
    [("bearer", None), ("oauth", {"grant_type": "client_credentials", "client_id": "c"})],
    ids=["key", "client-credentials"],
)
async def test_a_gateway_without_per_person_sign_in_is_unsupported(test_db, request_, stored, upstream, auth_type, oauth_config):
    gw = test_db.get(Gateway, stored.gateway_id)
    gw.auth_type, gw.oauth_config = auth_type, oauth_config
    test_db.commit()
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert answer == {"gateway_id": stored.gateway_id, "status": "unsupported"}
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_a_disabled_gateway_does_not_answer(test_db, request_, stored, upstream):
    test_db.get(Gateway, stored.gateway_id).enabled = False
    test_db.commit()
    answer = await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert answer == {"gateway_id": stored.gateway_id, "status": "no_answer", "reason": "disabled"}
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_no_identity_is_refused(test_db, request_, stored, upstream):
    with pytest.raises(HTTPException) as e:
        await list_own_tools(stored.gateway_id, request_, current_user=_AttrDict(), db=test_db)
    assert e.value.status_code == 401
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_without_gateways_read_is_refused(test_db, request_, stored, upstream, mock_permission_service):
    mock_permission_service.check_permission = AsyncMock(return_value=False)
    with pytest.raises(HTTPException) as e:
        await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert e.value.status_code == 403
    mock_permission_service.check_permission.assert_awaited()
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_unknown_gateway_is_404(test_db, request_, stored, upstream):
    with pytest.raises(HTTPException) as e:
        await _ask(test_db, request_, uuid.uuid4().hex, stored.alice)
    assert e.value.status_code == 404


@pytest.mark.asyncio
async def test_someone_elses_private_gateway_is_refused_by_the_real_access_check(test_db, request_, stored, upstream):
    gw = test_db.get(Gateway, stored.gateway_id)
    gw.visibility = "private"
    gw.owner_email = stored.bob
    test_db.commit()
    with pytest.raises(HTTPException) as e:
        await _ask(test_db, request_, stored.gateway_id, stored.alice)
    assert e.value.status_code in (403, 404)
    assert upstream.tokens == []


@pytest.mark.asyncio
async def test_listing_never_adds_to_the_saved_tools(test_db, request_, stored, upstream):
    before = test_db.execute(select(func.count()).select_from(Tool)).scalar_one()
    for email in (stored.alice, stored.bob, stored.carol):
        await _ask(test_db, request_, stored.gateway_id, email)
    assert test_db.execute(select(func.count()).select_from(Tool)).scalar_one() == before
