# -*- coding: utf-8 -*-
"""A per-person gateway's saved tool list never names the person whose sign-in fetched it.

Everyone on the gateway is shown the same saved descriptions, so an id one login put there reads as the caller's own.
"""

# Standard
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

# Third-Party
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# First-Party
from mcpgateway.db import Base, EmailUser
from mcpgateway.db import Gateway as DbGateway
from mcpgateway.db import OAuthToken
from mcpgateway.db import Tool as DbTool
from mcpgateway.schemas import ToolCreate
from mcpgateway.services.gateway_service import GatewayService
from mcpgateway.utils.login_identity import SIGNED_IN_USER, without_login_identity

XIAN = "U0BNF6492KB"
# Slack's own wordings (27 Dec 2026)
SEND = "Sends a message. If the user wants to send a message to themselves, the current logged in user's user_id is {}. Return the message link to the user."
MEMBERS = "Lists members of a Slack channel. Your user_id: {}. Does not support DMs."


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as session:
        session.add(EmailUser(email="xian@acme.example", password_hash="x"))
        session.add(DbGateway(id="gw-1", name="slack", slug="slack", url="https://mcp.slack.example/mcp", capabilities={}, transport="STREAMABLEHTTP"))
        session.add(OAuthToken(gateway_id="gw-1", user_id=XIAN, app_user_email="xian@acme.example", access_token="t"))
        session.commit()
        yield session


def _fetched(name, description):
    return ToolCreate(name=name, description=description, integration_type="MCP", request_type="STREAMABLEHTTP", url="https://mcp.slack.example/mcp")


def _sync(db, tools, **kwargs):
    gateway = db.get(DbGateway, "gw-1")
    result = GatewayService()._sync_gateway_catalog(db, gateway=gateway, tools=tools, resources=[], prompts=[], created_via="oauth", **kwargs)
    db.add_all(result.tools_to_add)
    db.commit()
    return {t.original_name: t for t in db.query(DbTool).all()}


def test_new_tools_are_saved_without_the_fetching_persons_id(db):
    saved = _sync(db, [_fetched("send", SEND.format(XIAN)), _fetched("members", MEMBERS.format(XIAN))], fetched_as="xian@acme.example")
    for name, text in (("send", SEND), ("members", MEMBERS)):
        assert saved[name].description == saved[name].original_description == text.format(SIGNED_IN_USER)


def test_a_list_saved_with_someones_id_is_cleaned_by_the_next_sign_in(db):
    assert XIAN in _sync(db, [_fetched("send", SEND.format(XIAN))])["send"].description
    saved = _sync(db, [_fetched("send", SEND.format(XIAN))], fetched_as="xian@acme.example")
    assert XIAN not in saved["send"].description + saved["send"].original_description


def test_a_list_fetched_with_a_shared_login_keeps_its_text(db):
    assert _sync(db, [_fetched("send", SEND.format(XIAN))])["send"].description == SEND.format(XIAN)


@pytest.mark.parametrize("text", ["Search from:xian@acme.example by default", "signed in as XIAN@acme.example."])
def test_the_login_email_goes_too_whatever_its_case(text):
    assert without_login_identity(text, ["xian@acme.example"]).lower().count("xian@acme") == 0


@pytest.mark.parametrize("text", [f"See {XIAN}X", f"See A{XIAN}", f"{XIAN}_2", "Use U0ABC12345", "", None])
def test_other_text_is_left_alone(text):
    assert without_login_identity(text, [XIAN]) == text


def test_an_id_too_short_to_tell_from_a_word_is_left_alone():
    assert without_login_identity("Returns the first 100 users", ["100", "first", "", None]) == "Returns the first 100 users"


@pytest.mark.asyncio
@pytest.mark.parametrize("grant_type, passed", [("authorization_code", "xian@acme.example"), ("client_credentials", None)])
async def test_a_manual_refresh_names_the_login_only_when_it_ran_on_one(grant_type, passed):
    service, session = GatewayService(), MagicMock()
    gateway = SimpleNamespace(id="gw-1", name="slack", url="https://mcp.slack.example/mcp", enabled=True, reachable=True, transport="STREAMABLEHTTP", auth_type="oauth", auth_value=None, auth_query_params=None, ca_certificate=None, oauth_config={"grant_type": grant_type})
    sync = MagicMock(side_effect=RuntimeError("far enough"))
    with (
        patch.object(service, "_resolve_auth_code_refresh_headers", AsyncMock(return_value=SimpleNamespace(headers={"Authorization": "Bearer t"}, warnings=[]))),
        patch.object(service, "_initialize_gateway", AsyncMock(return_value=({}, [object()], [], [], [], None))),
        patch.object(service, "_sync_gateway_catalog", sync),
        patch("mcpgateway.services.gateway_service.fresh_db_session") as fresh,
        pytest.raises(RuntimeError, match="far enough"),
    ):
        fresh.return_value.__enter__.return_value = session
        fresh.return_value.__exit__.return_value = False
        await service._refresh_gateway_tools_resources_prompts("gw-1", user_email="xian@acme.example", created_via="manual_refresh", gateway=gateway)
    assert sync.call_args.kwargs["fetched_as"] == passed
