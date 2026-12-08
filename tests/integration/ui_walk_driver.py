"""Stage 6D.4 browser walk, run by test_ui_walk.py with a Python that has Playwright.

    <python with playwright> ui_walk_driver.py <settings.json>

Visits every page as an analyst and as an administrator in headless Microsoft Edge, at a
desktop width (1366 px) and a phone width (390 px). Starts each traffic source from the Live
Monitor, fills Manual Prediction from a pasted CSV row (release 0.11) and submits it, creates a
report from alerts, previews retention and creates an account; as the analyst it also checks
that a success message fades (release 0.8.2).
Records console errors, page errors, failed requests, error responses that were not expected,
and pages wider than the screen, and saves a screenshot of every page. Prints a JSON summary.
It imports nothing from AlgoGuard.
"""

import json
import sys
import time
from pathlib import Path

from playwright.sync_api import (  # pyright: ignore[reportMissingImports]
    sync_playwright,
)

VIEWPORTS = {"desktop": {"width": 1366, "height": 768}, "phone": {"width": 390, "height": 844}}
FADE_WAIT = 9.5  # seconds; a success message fades 8 seconds after the pointer leaves it
SETTLE = 0.8  # seconds after a page loads, as visit() waits: the browser then fetches its icon


def main():
    settings = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    base, output = settings["base"], Path(settings["output"])
    output.mkdir(parents=True, exist_ok=True)
    pages, problems, sessions, fades, pastes = [], [], [], [], []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="msedge", headless=True)
        for viewport, size in VIEWPORTS.items():
            for role in ("analyst", "admin"):
                context = browser.new_context(viewport=size)
                page = context.new_page()
                expected: set[str] = set()
                watch(page, viewport, role, problems, expected)

                def visit(path, name, *, wait=0.8):
                    response = page.goto(base + path, wait_until="load")
                    time.sleep(wait)
                    record(page, viewport, role, name, response.status if response else None,
                           output, pages)

                # Sign-in, including a refused password, which answers with an error status.
                expected.add("/login")
                page.goto(base + "/login")
                page.fill("#email", settings[role]["email"])
                page.fill("#password", "Wrong!" + settings[role]["password"])
                page.click("button[type=submit]")
                page.wait_for_load_state("load")
                record(page, viewport, role, "login-refused", None, output, pages)
                page.fill("#email", settings[role]["email"])
                page.fill("#password", settings[role]["password"])
                page.click("button[type=submit]")
                page.wait_for_url(base + "/", timeout=60000)
                expected.discard("/login")
                record(page, viewport, role, "dashboard", 200, output, pages)

                if role == "analyst":
                    visit("/simulation", "predict")
                    # Release 0.11: one pasted CSV row fills every field, under the page's CSP.
                    page.fill("#csvPaste", settings["csv_paste"])
                    page.click("#csvPasteFill")
                    pastes.append({"viewport": viewport,
                                   "note": page.inner_text("#csvPasteNote"),
                                   "fields": page.eval_on_selector_all(
                                       ".simulation-form .form-grid input",
                                       "inputs => inputs.map(input => [input.name, input.value])")})
                    record(page, viewport, role, "predict-csv-pasted", None, output, pages)
                    page.click("form.simulation-form button[type=submit]")
                    page.wait_for_load_state("load")
                    record(page, viewport, role, "predict-result", None, output, pages)
                    visit("/monitor", "monitor")
                    for source, options in (
                        ("csv", {"#monitorSpeed": "max", "#monitorPersist": "attacks"}),
                        ("pcap", {"#monitorCapture": settings["pcap"],
                                  "#monitorSpeed": "fast", "#monitorPersist": "all"}),
                        ("live", {"#monitorPersist": "attacks"}),
                    ):
                        sessions.append(run_source(page, viewport, source, options, output,
                                                   pages, problems))
                    visit("/alerts", "alerts")  # release 0.8: Incoming, grouped by address
                    visit("/alerts?direction=all", "alerts-grouped-all")
                    visit("/alerts?view=list&direction=all", "alerts")
                    boxes = page.locator("input[name=alert_id]")
                    for index in range(min(2, boxes.count())):
                        boxes.nth(index).check()
                    if boxes.count():
                        page.click("button[form=reportForm]")
                        page.wait_for_load_state("load")
                        record(page, viewport, role, "report-created", None, output, pages)
                    visit("/reports", "reports")
                    visit("/logs", "logs")
                    visit("/nodes", "nodes")
                    walk_addresses(page, visit)
                    fades.append(check_messages_fade(page, base, viewport, role, output, pages,
                                                     problems))
                else:
                    visit("/admins", "accounts")
                    if viewport == "desktop":
                        page.fill("#email", settings["new_account"]["email"])
                        page.fill("#username", settings["new_account"]["username"])
                        page.fill("#password", settings["new_account"]["password"])
                        page.fill("#confirm_password", settings["new_account"]["password"])
                        page.click("form.admin-form button[type=submit]")
                        page.wait_for_load_state("load")
                        record(page, viewport, role, "account-created", None, output, pages)
                    visit("/nodes", "nodes")
                    visit("/computers", "computers")
                    visit("/retention", "retention-preview")
                    visit("/alerts", "alerts")
                    visit("/reports", "reports")
                    report_link = page.locator("a[href^='/reports/']")
                    if report_link.count():
                        report_link.first.click()
                        page.wait_for_load_state("load")
                        record(page, viewport, role, "report-detail", None, output, pages)
                    visit("/logs", "logs")
                    visit("/monitor", "monitor")
                    visit("/simulation", "predict")
                    walk_addresses(page, visit)
                expected.add("/no-such-page")
                visit("/no-such-page", "not-found")
                page.goto(base + "/", wait_until="load")  # the error page has no menu
                if page.locator("nav .navbar-toggler").is_visible():
                    page.click("nav .navbar-toggler")  # the phone layout folds the menu
                    page.wait_for_selector("#mainNav.show", timeout=5000)
                page.click("button[data-bs-target='#logoutConfirmModal']")
                page.click("button.btn-logout-confirm")
                page.wait_for_url("**/login**", timeout=30000)
                record(page, viewport, role, "logged-out", None, output, pages)
                context.close()
        browser.close()
    print(json.dumps({"pages": pages, "problems": problems, "sessions": sessions,
                      "fades": fades, "pastes": pastes}))


def walk_addresses(page, visit):
    """Release 0.8: the Addresses page, one address's page and the Blocked page."""
    visit("/addresses?period=30", "addresses")
    link = page.locator("a.address-link")
    if link.count():
        visit(link.first.get_attribute("href"), "address")
    visit("/blocked", "blocked", wait=1.5)


def check_messages_fade(page, base, viewport, role, output, pages, problems):
    """Release 0.8.2 in a real browser: a success message stays while the pointer is on it and
    fades once the pointer has left. Names the first address on Addresses, then removes the name
    again (both answers are success messages). Like visit(), it waits SETTLE seconds after each
    page loads, so that no page is left while the browser still fetches its icon (DEF-45)."""
    page.goto(base + "/addresses?period=30", wait_until="load")
    time.sleep(SETTLE)
    link = page.locator("a.address-link")
    if not link.count():
        return None
    page.goto(base + link.first.get_attribute("href"), wait_until="load")
    time.sleep(SETTLE)
    page.fill("#name", "Walk check")
    page.click("form.address-name-form button[type=submit]")
    page.wait_for_load_state("load")
    message = page.locator(".flash-stack .alert")
    result = {"viewport": viewport, "role": role,
              "shown": message.count() == 1 and message.first.is_visible(),
              "held_while_pointed": False, "gone_after_leaving": False}
    if result["shown"]:
        message.first.hover()
        time.sleep(FADE_WAIT)
        result["held_while_pointed"] = message.count() == 1 and message.first.is_visible()
        size = page.viewport_size or {"width": 2, "height": 2}
        # The far corner, away from the message and from the menu, which opens on hover.
        page.mouse.move(size["width"] - 2, size["height"] - 2)
        time.sleep(FADE_WAIT)
        result["gone_after_leaving"] = message.count() == 0
    record(page, viewport, role, "address-message-faded", None, output, pages)
    page.fill("#name", "")
    page.click("form.address-name-form button[type=submit]")
    page.wait_for_load_state("load")
    time.sleep(SETTLE)
    if not (result["shown"] and result["held_while_pointed"] and result["gone_after_leaving"]):
        problems.append({"viewport": viewport, "role": role, "kind": "message fading",
                         "text": json.dumps(result), "url": page.url})
    return result


def watch(page, viewport, role, problems, expected):
    where = {"viewport": viewport, "role": role}

    def console(message):
        # The browser also logs the deliberate error responses (a refused sign-in, an unknown
        # address); those are checked as responses below.
        if message.type == "error" and not any(page.url.split("?")[0].endswith(path)
                                               for path in expected):
            problems.append({**where, "kind": "console", "text": message.text,
                             "url": page.url})

    def failed(request):
        # A poll still in flight when the page navigates away is aborted by the browser.
        if request.failure == "net::ERR_ABORTED" and request.resource_type in ("fetch", "xhr"):
            return
        problems.append({**where, "kind": "request failed", "url": request.url,
                         "text": request.failure})

    def response(reply):
        if reply.status >= 400 and not any(reply.url.split("?")[0].endswith(item)
                                           for item in expected):
            problems.append({**where, "kind": f"HTTP {reply.status}", "url": reply.url,
                             "text": reply.status_text})

    page.on("console", console)
    page.on("pageerror", lambda error: problems.append(
        {**where, "kind": "page error", "text": str(error), "url": page.url}))
    page.on("requestfailed", failed)
    page.on("response", response)


def record(page, viewport, role, name, status, output, pages):
    overflow = page.evaluate(
        "document.documentElement.scrollWidth - document.documentElement.clientWidth")
    # Where the overflow starts: elements past the right edge whose parent is not.
    wide = page.evaluate("""() => {
        const edge = document.documentElement.clientWidth + 1;
        const past = element => element.getBoundingClientRect().right > edge;
        return [...document.querySelectorAll('body *')]
            .filter(element => past(element) && !past(element.parentElement))
            .slice(0, 5)
            .map(element => element.tagName.toLowerCase() + '.' + [...element.classList].join('.')
                 + ' ' + Math.round(element.getBoundingClientRect().width) + 'px');
    }""") if overflow > 0 else []
    desktop = viewport == "desktop"
    # Release 0.8.3: at the desktop width every table cell is laid out as a cell; a cell made
    # a flex box no longer fills its row (DEF-47). Hidden cells are fine.
    loose_cells = page.evaluate("""() => [...document.querySelectorAll('td, th')]
        .filter(cell => !['table-cell', 'none'].includes(getComputedStyle(cell).display))
        .slice(0, 5)
        .map(cell => cell.tagName.toLowerCase() + '.' + [...cell.classList].join('.') + ' '
             + getComputedStyle(cell).display)""") if desktop else []
    # ... and the Live Monitor's feed fits its panel without a sideways scroll (DEF-48).
    feed_overflow = page.evaluate("""() => {
        const feed = document.querySelector('.monitor-feed-scroll');
        return feed ? feed.scrollWidth - feed.clientWidth : 0;
    }""") if desktop and name.startswith("monitor") else 0
    # Release 0.8.4: every typed attack in the feed lists all nine estimates (closed at first).
    type_estimates = page.evaluate("""() => {
        const toggles = [...document.querySelectorAll('#feedBody details.type-estimates')];
        return {typed_rows: document.querySelectorAll('#feedBody .feed-type').length,
                toggles: toggles.length, open: toggles.filter(item => item.open).length,
                items: toggles.length ? toggles[0].querySelectorAll('li').length : 0};
    }""") if desktop and name.startswith("monitor") else None
    shot = output / f"{viewport}-{role}-{name}.jpg"
    page.screenshot(path=str(shot), type="jpeg", quality=55, full_page=True)
    pages.append({"viewport": viewport, "role": role, "page": name, "status": status,
                  "url": page.url, "title": page.title(), "overflow_px": overflow,
                  "overflowing_elements": wide, "loose_cells": loose_cells,
                  "feed_overflow_px": feed_overflow, "type_estimates": type_estimates,
                  "screenshot": shot.name})


def wait_state(page, accept, seconds):
    """The Live Monitor's state text once ``accept`` takes it, or None after ``seconds``."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = page.locator("#monitorState").inner_text().strip().lower()
        if accept(state):
            return state
        time.sleep(0.25)
    return None


RELEASING = "Try again shortly"


def press_start(page, problems, seconds=30):
    """Press Start until AlgoGuard accepts the session; return the status of its last answer.

    Right after a stop the previous capture may still be releasing its resources. AlgoGuard
    then answers 409 and asks to try again shortly (test_model_recovery waits the same way).
    Those designed refusals are retried and not counted as problems (DEF-33); any other
    answer, or a refusal that outlasts ``seconds``, is returned and stays recorded.
    """
    deadline = time.monotonic() + seconds
    while True:
        before = len(problems)
        with page.expect_response(
                lambda reply: reply.url.split("?")[0].endswith("/monitor/start")) as answer:
            page.click("#monitorStart")
        reply = answer.value
        if reply.status != 409 or RELEASING not in reply.text() or time.monotonic() > deadline:
            return reply.status
        page.wait_for_timeout(500)  # the browser logs the refusal too; let it arrive first
        _set_aside_409(problems, before, "/monitor/start")


ENDED = "No monitoring session is running"


def press_stop(page, problems, ended):
    """Press Stop once; return the status of its answer.

    A sample or packet-file replay can end on its own between the check that Stop is enabled
    and the click. AlgoGuard then rightly answers 409, "No monitoring session is running".
    That refusal is set aside, not counted as a problem, when ``ended()`` confirms the page
    shows the replay completed (DEF-54). For a live capture, which never ends on its own,
    ``ended`` is None and the refusal stays recorded, as does any other answer.
    """
    before = len(problems)
    with page.expect_response(
            lambda reply: reply.url.split("?")[0].endswith("/monitor/stop")) as answer:
        page.click("#monitorStop")
    reply = answer.value
    if reply.status == 409 and ENDED in reply.text() and ended is not None and ended():
        page.wait_for_timeout(500)  # the browser logs the refusal too; let it arrive first
        _set_aside_409(problems, before, "/monitor/stop")
    return reply.status


def _set_aside_409(problems, before, path):
    """Drop the 409 for ``path`` and the browser's console line about it, logged since
    ``before``; nothing else."""
    problems[before:] = [item for item in problems[before:] if not (
        (item["kind"] == "HTTP 409" and item["url"].split("?")[0].endswith(path))
        or (item["kind"] == "console" and "409" in item["text"]))]


def run_source(page, viewport, source, options, output, pages, problems):
    page.select_option("#monitorSource", source)
    for selector, value in options.items():
        page.select_option(selector, value)
    status = press_start(page, problems)
    began = time.monotonic()
    # Polled from here: the page's Content Security Policy rightly refuses the string
    # evaluation that Playwright's wait_for_function relies on. A refused start leaves the
    # previous session's state on the page, so the answer to Start is checked first.
    if status != 200 or wait_state(page, lambda state: state != "idle", 30) is None:
        record(page, viewport, "analyst", f"monitor-{source}-not-started", None, output, pages)
        return {"viewport": viewport, "source": source, "feed_rows": 0, "state": "not started",
                "message": page.locator("#monitorMessage").inner_text(),
                "seconds": round(time.monotonic() - began, 1), "score_band_shown": False}
    seconds = 25 if source == "live" else 12
    time.sleep(seconds)
    rows = page.locator("#feedBody tr").count()
    bands = page.locator("#feedBody").inner_text()
    record(page, viewport, "analyst", f"monitor-{source}-running", None, output, pages)
    if not page.locator("#monitorStop").is_disabled():
        press_stop(page, problems, None if source == "live" else lambda: wait_state(
            page, lambda state: "completed" in state, 10) is not None)
    state = wait_state(page, lambda state: any(
        word in state for word in ("stopped", "completed", "error")), 60) or "did not end"
    message = page.locator("#monitorMessage").inner_text()
    record(page, viewport, "analyst", f"monitor-{source}-ended", None, output, pages)
    return {"viewport": viewport, "source": source, "feed_rows": rows, "state": state,
            "message": message, "seconds": round(time.monotonic() - began, 1),
            "score_band_shown": any(band in bands for band in ("Low", "Medium", "High",
                                                                "Very high"))}


if __name__ == "__main__":
    main()
