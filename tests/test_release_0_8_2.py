"""Release 0.8.2: messages that report success fade, and Block and Unblock mention Windows'
permission question only when Windows will ask (DEF-44).

The page marks which messages fade; the script that fades them is run in
tests/flash_messages.test.cjs. Against the offline fake Supabase service, like
tests/test_release_0_8.py.
"""

from html.parser import HTMLParser

import pytest

import cloud_monitor
from services.firewall import Firewall
from tests.cloud_support import signed_in
from tests.test_firewall import FakePowerShell
from tests.test_release_0_8 import _live_flow

ADDRESS = "45.33.32.156"


@pytest.fixture(autouse=True)
def fresh_support_checks():
    cloud_monitor._DIRECTION_SUPPORT.clear()
    yield
    cloud_monitor._DIRECTION_SUPPORT.clear()


class _Page(HTMLParser):
    """What a browser reads from a page: its messages (category, fades), the question each form
    asks before it posts (by the address it posts to), and the nonces of the scripts that
    start the fading."""

    def __init__(self, html):
        super().__init__()
        self.messages, self.questions, self.fade_nonces = [], {}, []
        self._script_nonce = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        classes = (attributes.get("class") or "").split()
        if tag == "div" and "alert-dismissible" in classes:
            category = next(name.removeprefix("alert-") for name in classes
                            if name.startswith("alert-") and name != "alert-dismissible")
            self.messages.append((category, "data-autohide" in attributes))
        elif tag == "form" and "data-confirm" in attributes:
            self.questions[attributes.get("action")] = attributes["data-confirm"]
        elif tag == "script":
            self._script_nonce = attributes.get("nonce")

    def handle_endtag(self, tag):
        if tag == "script":
            self._script_nonce = None

    def handle_data(self, data):
        if self._script_nonce and "fadeSuccessMessages(document)" in data:
            self.fade_nonces.append(self._script_nonce)


def _nonce(response):
    return response.headers["Content-Security-Policy"].split("'nonce-", 1)[1].split("'", 1)[0]


def test_messages_that_report_success_fade_and_warnings_and_errors_stay(cloud):
    _live_flow(cloud, "192.168.50.31")
    client = signed_in(cloud.app)
    named = client.post("/addresses/192.168.50.31/name", data={
        "_csrf_token": client.csrf, "name": "Printer"}, follow_redirects=True)
    page = _Page(named.get_data(as_text=True))
    assert page.messages == [("success", True)]
    assert page.fade_nonces == [_nonce(named)]  # the script runs under the page's policy
    never_live = client.post("/blocked", data={"_csrf_token": client.csrf, "address": ADDRESS},
                             follow_redirects=True)
    assert _Page(never_live.get_data(as_text=True)).messages == [("warning", False)]
    not_an_address = client.post("/blocked", data={"_csrf_token": client.csrf,
                                                   "address": "not-an-address"},
                                 follow_redirects=True)
    assert _Page(not_an_address.get_data(as_text=True)).messages == [("danger", False)]


@pytest.mark.parametrize("admin", [False, True], ids=["windows-asks", "runs-as-administrator"])
def test_block_and_unblock_mention_windows_permission_only_when_windows_will_ask(cloud, admin):
    powershell = FakePowerShell(protected={"gateways": ["192.168.50.1"], "dns": ["192.168.50.1"]})
    cloud.services.firewall = Firewall(run=powershell, is_admin=lambda: admin, windows=True,
                                       local_addresses=lambda: frozenset({"192.168.50.10"}))
    _live_flow(cloud, ADDRESS)
    client = signed_in(cloud.app)
    before = client.get(f"/addresses/{ADDRESS}").get_data(as_text=True)
    block = _Page(before).questions["/blocked"]
    assert block.startswith(f"Block {ADDRESS} on this PC, both ways?")
    assert ("Windows will ask for administrator permission." in block) is not admin
    assert ("Windows asks for administrator permission" in before) is not admin
    assert ("so Windows will not ask for permission" in before) is admin
    client.post("/blocked", data={"_csrf_token": client.csrf, "address": ADDRESS})
    listing = client.get("/blocked").get_data(as_text=True)
    unblock = _Page(listing).questions["/blocked/remove"]
    assert unblock.startswith(f"Unblock {ADDRESS} on this PC?")
    assert ("Windows will ask for administrator permission." in unblock) is not admin
