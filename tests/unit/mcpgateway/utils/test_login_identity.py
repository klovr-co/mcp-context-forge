# -*- coding: utf-8 -*-
"""What counts as a login's identity in an upstream's text."""

# Third-Party
import pytest

# First-Party
from mcpgateway.utils.login_identity import SIGNED_IN_USER, without_login_identity

SLACK_ID = "U0BNF6492KB"


@pytest.mark.parametrize("text", ["Your user_id: {}.", "({})", "from:<@{}>", "'{}'"])
def test_an_id_standing_on_its_own_is_replaced(text):
    assert without_login_identity(text.format(SLACK_ID), [SLACK_ID]) == text.format(SIGNED_IN_USER)


def test_the_email_goes_too_whatever_its_case():
    assert without_login_identity("Signed in as Xian@Acme.example.", [SLACK_ID, "xian@acme.example"]) == f"Signed in as {SIGNED_IN_USER}."


@pytest.mark.parametrize("text", [f"{SLACK_ID}X", f"A{SLACK_ID}", f"{SLACK_ID}_2", "Use U0ABC12345", "", None])
def test_other_text_is_left_alone(text):
    assert without_login_identity(text, [SLACK_ID]) == text


def test_an_id_too_short_to_tell_from_a_word_is_left_alone():
    assert without_login_identity("Returns the first 100 users", ["100", "first", "", None]) == "Returns the first 100 users"
