# -*- coding: utf-8 -*-
"""A per-person gateway's saved tool list never names the person whose sign-in fetched it.

Everyone on the gateway is listed the same saved descriptions, so an id one login put there reads as the caller's own.
"""

# Standard
from contextlib import contextmanager
from unittest.mock import AsyncMock, patch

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

PERSON, SLACK_ID = "xian@acme.example", "U0BNF6492KB"
# Slack's own wordings (27 Dec 2026)
SEND = "Sends a message. If the user wants to send a message to themselves, the current logged in user's user_id is {}. Return the message link to the user."
MEMBERS = "Lists members of a Slack channel. Your user_id: {}. Does not support DMs."


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as session:
        session.add(EmailUser(email=PERSON, password_hash="x"))
        session.add(
            DbGateway(
                id="gw-1",
                name="slack",
                slug="slack",
                url="https://mcp.slack.example/mcp",
                capabilities={},
                transport="STREAMABLEHTTP",
                auth_type="oauth",
                oauth_config={"grant_type": "authorization_code"},
            )
        )
        session.add(OAuthToken(gateway_id="gw-1", user_id=SLACK_ID, app_user_email=PERSON, access_token="opaque"))
        session.commit()
        yield session


def _answer():
    tools = [ToolCreate.model_validate({"name": name, "description": text.format(SLACK_ID), "inputSchema": {"type": "object"}}) for name, text in (("send", SEND), ("members", MEMBERS))]
    for tool in tools:
        tool.request_type = "STREAMABLEHTTP"
    return ({}, tools, [], [], [], None)


async def _sign_in(db):
    service = GatewayService()
    with patch.object(service, "connect_to_streamablehttp_server", AsyncMock(return_value=_answer())):
        await service.fetch_tools_after_oauth(db, "gw-1", PERSON)
    return _saved(db)


async def _refresh(db, **kwargs):
    @contextmanager
    def same_session():
        yield db

    service = GatewayService()
    with patch.object(service, "_initialize_gateway", AsyncMock(return_value=_answer())), patch("mcpgateway.services.gateway_service.fresh_db_session", same_session):
        result = await service._refresh_gateway_tools_resources_prompts("gw-1", created_via="manual_refresh", **kwargs)
    assert result["success"], result
    return _saved(db)


def _saved(db):
    db.expire_all()
    return {tool.original_name: (tool.description, tool.original_description) for tool in db.query(DbTool).all()}


def _assert_names_nobody(saved):
    for name, text in (("send", SEND), ("members", MEMBERS)):
        before, after = text.split("{}")
        for description in saved[name]:
            assert SLACK_ID not in description and PERSON not in description
            assert description.startswith(before) and description.endswith(after)


@pytest.mark.asyncio
async def test_a_sign_in_saves_the_tools_without_that_persons_id(db):
    _assert_names_nobody(await _sign_in(db))


@pytest.mark.asyncio
async def test_a_refresh_on_a_persons_own_login_saves_the_tools_without_their_id(db):
    _assert_names_nobody(await _refresh(db, user_email=PERSON))


@pytest.mark.asyncio
async def test_a_list_already_saved_with_someones_id_is_cleaned_by_the_next_sign_in(db):
    gateway = db.get(DbGateway, "gw-1")
    for name, text in (("send", SEND), ("members", MEMBERS)):
        old = text.format(SLACK_ID)
        db.add(DbTool(original_name=name, custom_name=name, custom_name_slug=name, description=old, original_description=old, url=gateway.url, input_schema={}, gateway_id="gw-1", created_via="oauth"))
    db.commit()
    _assert_names_nobody(await _sign_in(db))


@pytest.mark.asyncio
async def test_a_list_fetched_with_a_login_everyone_shares_keeps_its_id(db):
    db.get(DbGateway, "gw-1").oauth_config = {"grant_type": "client_credentials"}
    db.commit()
    saved = await _refresh(db, user_email=PERSON)
    assert saved["send"][0] == SEND.format(SLACK_ID)
