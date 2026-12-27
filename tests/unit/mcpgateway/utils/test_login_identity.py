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


@pytest.mark.parametrize("text", [f"{SLACK_ID}X", f"A{SLACK_ID}", f"{SLACK_ID}_2", SLACK_ID.lower(), "Use U0ABC12345", "", None])
def test_other_text_is_left_alone(text):
    assert without_login_identity(text, [SLACK_ID]) == text


@pytest.mark.parametrize("text", ["ops.xian@acme.example", "xian@acme.example.org", "big-xian@acme.example"])
def test_a_longer_email_address_is_left_alone(text):
    assert without_login_identity(text, ["xian@acme.example"]) == text


def test_an_id_that_starts_an_email_address_does_not_cut_it():
    assert without_login_identity("alice1 is alice1@other.example", ["alice1", "alice1@acme.example"]) == f"{SIGNED_IN_USER} is alice1@other.example"
    assert without_login_identity("As alice1@acme.example", ["alice1", "alice1@acme.example"]) == f"As {SIGNED_IN_USER}"


def test_an_id_that_reads_as_a_word_is_left_alone():
    text = "The channel name is required. Returns the first 100 users, or unknown_user."
    assert without_login_identity(text, ["channel", "first", "100", "unknown_user", "", None]) == text
