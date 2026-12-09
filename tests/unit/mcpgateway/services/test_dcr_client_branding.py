# -*- coding: utf-8 -*-
"""DCR requests and the CIMD document carry the configured logo_uri and client_uri."""

# Standard
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

# Third-Party
import pytest

# First-Party
from mcpgateway.services.cimd_service import CimdService
from mcpgateway.services.dcr_service import DcrService

LOGO = "https://gateway.example.com/logo.png"
HOME = "https://gateway.example.com"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])


async def _sent_registration(dcr_service, test_db):
    response = MagicMock(status_code=201)
    response.json = MagicMock(return_value={"client_id": uuid.uuid4().hex, "redirect_uris": []})
    client = AsyncMock()
    client.post = AsyncMock(return_value=response)
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=client)
    cm.__aexit__ = AsyncMock(return_value=False)
    with (
        patch.object(dcr_service, "discover_as_metadata", AsyncMock(return_value={"registration_endpoint": "https://as.example.com/register"})),
        patch("mcpgateway.services.dcr_service.get_isolated_http_client", return_value=cm),
    ):
        await dcr_service.register_client(uuid.uuid4().hex, "GW", "https://as.example.com", "https://gateway.example.com/oauth/callback", ["read"], test_db)
    return client.post.call_args.kwargs["json"]


@pytest.mark.asyncio
async def test_registration_sends_logo_and_home_page(test_db):
    dcr_service = DcrService()
    with patch.object(dcr_service.settings, "dcr_client_logo_uri", LOGO), patch.object(dcr_service.settings, "dcr_client_uri", HOME):
        sent = await _sent_registration(dcr_service, test_db)
    assert sent["logo_uri"] == LOGO
    assert sent["client_uri"] == HOME


@pytest.mark.asyncio
async def test_registration_without_settings_sends_neither(test_db):
    dcr_service = DcrService()
    with patch.object(dcr_service.settings, "dcr_client_logo_uri", None), patch.object(dcr_service.settings, "dcr_client_uri", None):
        sent = await _sent_registration(dcr_service, test_db)
    assert "logo_uri" not in sent
    assert "client_uri" not in sent


def test_cimd_document_carries_logo_and_home_page():
    service = CimdService()
    with patch.object(service.settings, "dcr_client_logo_uri", LOGO), patch.object(service.settings, "dcr_client_uri", HOME):
        doc = service.build_document()
    assert doc["logo_uri"] == LOGO
    assert doc["client_uri"] == HOME


def test_cimd_document_without_settings_has_neither():
    service = CimdService()
    with patch.object(service.settings, "dcr_client_logo_uri", None), patch.object(service.settings, "dcr_client_uri", None):
        doc = service.build_document()
    assert "logo_uri" not in doc
    assert "client_uri" not in doc


def test_settings_read_both_from_the_environment(monkeypatch):
    from mcpgateway.config import Settings

    monkeypatch.setenv("DCR_CLIENT_LOGO_URI", LOGO)
    monkeypatch.setenv("DCR_CLIENT_URI", HOME)
    settings = Settings(_env_file=None)
    assert settings.dcr_client_logo_uri == LOGO
    assert settings.dcr_client_uri == HOME
