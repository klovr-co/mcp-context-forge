# -*- coding: utf-8 -*-
"""Location: ./mcpgateway/utils/login_identity.py
Copyright contributors to the MCP-CONTEXT-FORGE project
SPDX-License-Identifier: Apache-2.0

Take one person's identity out of text that everyone on a gateway will read.

An upstream may write the signed-in user into its tool descriptions ("Your user_id: U0ABC12345"). On a gateway where
each person signs in, the descriptions are saved from whichever login fetched them last and listed to every caller.
"""

# Standard
from collections.abc import Iterable
import re
from typing import Optional

SIGNED_IN_USER = '[the signed-in user\'s own id: look it up with this server\'s profile or "who am I" tool]'

# Shorter ids ("42", "admin") can't be told from ordinary words.
MIN_IDENTIFIER_LENGTH = 6


def without_login_identity(text: Optional[str], identifiers: Iterable[Optional[str]]) -> Optional[str]:
    """Replace a login's identifiers in a text with a note on how to look them up.

    Args:
        text: The upstream's text.
        identifiers: The login's upstream user id and email.

    Returns:
        The text, changed only where an identifier stands on its own.

    Examples:
        >>> without_login_identity("Your user_id: U0ABC12345.", ["U0ABC12345"]) == f"Your user_id: {SIGNED_IN_USER}."
        True
        >>> without_login_identity("Page U0ABC123456", ["U0ABC12345", None])
        'Page U0ABC123456'
    """
    known = [re.escape(i) for i in identifiers if i and len(i) >= MIN_IDENTIFIER_LENGTH]
    if not text or not known:
        return text
    return re.sub(rf"(?<!\w)(?:{'|'.join(known)})(?!\w)", lambda _: SIGNED_IN_USER, text, flags=re.IGNORECASE)
