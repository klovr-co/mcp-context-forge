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
from mcpgateway.services.tool_service import ToolService
from mcpgateway.utils.login_identity import SIGNED_IN_USER

PERSON, SLACK_ID = "xian@acme.example", "U0BNF6492KB"
COLLEAGUE, COLLEAGUE_ID = "max@acme.example", "U0BN9QS4KCM"
# Slack's own wordings (27 Dec 2026)
SEND = "Sends a message. If the user wants to send a message to themselves, the current logged in user's user_id is {}. Return the message link to the user."
MEMBERS = "Lists members of a Slack channel. Your user_id: {}. Does not support DMs."
WHOSE = "Reads a profile. Signed in as {}."  # an upstream that writes the email


def _texts(upstream_id, email):
    return {"send": SEND.format(upstream_id), "members": MEMBERS.format(upstream_id), "whose": WHOSE.format(email)}


CLEAN = _texts(SIGNED_IN_USER, SIGNED_IN_USER)


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as session:
        session.add_all([EmailUser(email=PERSON, password_hash="x"), EmailUser(email=COLLEAGUE, password_hash="x")])
        session.add(
            DbGateway(
                id="gw-1",
                name="slack",
                slug="slack",
                url="https://mcp.slack.example/mcp",
                capabilities={},
                transport="STREAMABLEHTTP",
                auth_type="oauth",
                visibility="public",
                oauth_config={"grant_type": "authorization_code"},
            )
        )
        session.add(OAuthToken(gateway_id="gw-1", user_id=SLACK_ID, app_user_email=PERSON, access_token="opaque"))
        session.add(OAuthToken(gateway_id="gw-1", user_id=COLLEAGUE_ID, app_user_email=COLLEAGUE, access_token="opaque"))
        session.commit()
        yield session


def _answer(upstream_id=SLACK_ID, email=PERSON):
    tools = [ToolCreate.model_validate({"name": name, "description": text, "inputSchema": {"type": "object"}}) for name, text in _texts(upstream_id, email).items()]
    for tool in tools:
        tool.request_type = "STREAMABLEHTTP"
    return ({}, tools, [], [], [], None)


async def _sign_in(db, email=PERSON, upstream_id=SLACK_ID):
    service = GatewayService()
    with patch.object(service, "connect_to_streamablehttp_server", AsyncMock(return_value=_answer(upstream_id, email))):
        await service.fetch_tools_after_oauth(db, "gw-1", email)
    return _saved(db)


async def _refresh(db, answer=None, **kwargs):
    @contextmanager
    def same_session():
        yield db

    service = GatewayService()
    with (
        patch.object(service, "_initialize_gateway", AsyncMock(side_effect=answer or (lambda **_: _answer()))),
        patch("mcpgateway.services.gateway_service.fresh_db_session", same_session),
    ):
        result = await service._refresh_gateway_tools_resources_prompts("gw-1", created_via="manual_refresh", **kwargs)
    assert result["success"], result
    return _saved(db)


def _saved(db):
    db.expire_all()
    rows = {tool.original_name: tool for tool in db.query(DbTool).all()}
    assert {name: tool.original_description for name, tool in rows.items()} == {name: tool.description for name, tool in rows.items()}
    return {name: tool.description for name, tool in rows.items()}


@pytest.mark.asyncio
async def test_a_sign_in_saves_the_tools_without_that_persons_id_or_email(db):
    assert await _sign_in(db) == CLEAN


@pytest.mark.asyncio
async def test_a_colleague_is_listed_tools_that_name_nobody(db):
    await _sign_in(db)
    listed, _ = await ToolService().list_tools(db, user_email=COLLEAGUE)
    assert {tool.original_name: tool.description for tool in listed} == CLEAN


@pytest.mark.asyncio
async def test_the_next_person_to_sign_in_is_not_named_either(db):
    await _sign_in(db)
    before = {tool.id: tool.version for tool in db.query(DbTool).all()}
    assert await _sign_in(db, COLLEAGUE, COLLEAGUE_ID) == CLEAN
    assert {tool.id: tool.version for tool in db.query(DbTool).all()} == before


@pytest.mark.asyncio
async def test_a_refresh_on_a_persons_own_login_saves_the_tools_without_their_id_or_email(db):
    assert await _refresh(db, user_email=PERSON) == CLEAN


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["signs in as another account", "signs out"])
async def test_a_login_that_changes_while_the_upstream_answers_is_still_taken_out(db, change):
    def answer(**_):
        login = db.query(OAuthToken).filter_by(app_user_email=PERSON).one()
        if change == "signs out":
            db.delete(login)
        else:
            login.user_id = "U0NEWACCT11"
        db.commit()
        return _answer()

    assert await _refresh(db, answer, user_email=PERSON) == CLEAN


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", [_sign_in, _refresh])
@pytest.mark.parametrize("token_of", [SLACK_ID, "U0NEWACCT11"])
async def test_a_login_that_changes_while_its_token_is_read_is_still_taken_out(db, fetch, token_of):
    async def token_read_as_the_account_changes(*_args, **_kwargs):
        db.query(OAuthToken).filter_by(app_user_email=PERSON).one().user_id = "U0NEWACCT11"
        db.commit()
        return "opaque"

    with patch("mcpgateway.services.token_storage_service.TokenStorageService.get_user_token", token_read_as_the_account_changes):
        saved = await (_sign_in(db, upstream_id=token_of) if fetch is _sign_in else _refresh(db, lambda **_: _answer(token_of), user_email=PERSON))
    assert saved == CLEAN


@pytest.mark.asyncio
async def test_a_list_already_saved_with_someones_id_is_cleaned_by_the_next_sign_in(db):
    gateway = db.get(DbGateway, "gw-1")
    for name, old in _texts(SLACK_ID, PERSON).items():
        db.add(DbTool(original_name=name, custom_name=name, custom_name_slug=name, description=old, original_description=old, url=gateway.url, input_schema={}, gateway_id="gw-1", created_via="oauth"))
    db.commit()
    assert await _sign_in(db, COLLEAGUE, COLLEAGUE_ID) == CLEAN


@pytest.mark.asyncio
async def test_a_list_fetched_with_a_login_everyone_shares_keeps_its_id(db):
    db.get(DbGateway, "gw-1").oauth_config = {"grant_type": "client_credentials"}
    db.commit()
    assert await _refresh(db, user_email=PERSON) == _texts(SLACK_ID, PERSON)
