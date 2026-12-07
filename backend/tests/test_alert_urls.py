"""Alert channel addresses end up in the root host watchdog's curl call."""

import pytest
from pydantic import ValidationError

from app.schemas import AlertConfigIn


@pytest.mark.parametrize("url", [
    "https://hooks.example/h?x=1", "http://192.0.2.5:8080/hook", "https://[2001:db8::1]/bot",
])
def test_plain_http_urls_are_accepted(url):
    assert AlertConfigIn(webhook=url, telegram_api=url).webhook == url


@pytest.mark.parametrize("url", [
    "-K/etc/shadow", "ftp://files.example/x", "https://a.example/x y", "https://a.example/'x",
    'https://a.example/"x', "https://a.example/\\x", "https:///nohost", "file:///etc/passwd",
])
@pytest.mark.parametrize("field", ["webhook", "telegram_api"])
def test_other_values_are_rejected(field, url):
    with pytest.raises(ValidationError):
        AlertConfigIn(**{field: url})


def test_empty_values_keep_meaning_and_chat_has_no_spaces():
    assert AlertConfigIn(webhook="", telegram_api="").webhook == ""
    with pytest.raises(ValidationError):
        AlertConfigIn(telegram_chat="-100 -K x")
