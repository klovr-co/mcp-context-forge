# -*- coding: utf-8 -*-
"""Location: ./tests/unit/mcpgateway/services/test_cimd_needs_pkce_and_auth_method.py
Copyright contributors to the MCP-CONTEXT-FORGE project
SPDX-License-Identifier: Apache-2.0

Automatic CIMD selection falls back to DCR when the authorization server doesn't
advertise PKCE S256, or lists token endpoint auth methods without the document's.
"""

# Third-Party
import pytest

# Local
from .test_cimd_service import _service, _settings, ISSUER

CIMD = {"client_id_metadata_document_supported": True}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("extra", "settings", "expected", "reason"),
    [
        ({"code_challenge_methods_supported": ["S256"]}, {}, True, None),
        ({"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"]}, {}, True, None),
        ({}, {}, False, "pkce_s256_not_advertised"),
        ({"code_challenge_methods_supported": ["plain"]}, {}, False, "pkce_s256_not_advertised"),
        ({"code_challenge_methods_supported": None}, {}, False, "pkce_s256_not_advertised"),
        ({"code_challenge_methods_supported": True}, {}, False, "pkce_s256_not_advertised"),
        ({"code_challenge_methods_supported": "S256"}, {}, False, "pkce_s256_not_advertised"),
        ({"code_challenge_methods_supported": {"S256": False}}, {}, False, "pkce_s256_not_advertised"),
        ({"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["client_secret_basic"]}, {}, False, "auth_method_not_supported"),
        ({"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": 0}, {}, False, "auth_method_not_supported"),
        ({"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": "none"}, {}, False, "auth_method_not_supported"),
        ({"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": {"none": False}}, {}, False, "auth_method_not_supported"),
        ({"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": []}, {}, False, "auth_method_not_supported"),
        (
            {"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["none"]},
            {"cimd_token_endpoint_auth_method": "private_key_jwt"},
            False,
            "auth_method_not_supported",
        ),
        (
            {"code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["private_key_jwt"]},
            {"cimd_token_endpoint_auth_method": "private_key_jwt"},
            True,
            None,
        ),
    ],
)
async def test_cimd_needs_pkce_and_auth_method(extra, settings, expected, reason):
    service = _service(_settings(**settings), {**CIMD, **extra})

    assert await service.is_applicable(ISSUER, service.redirect_uri) is expected
    assert service.skip_reason == reason
