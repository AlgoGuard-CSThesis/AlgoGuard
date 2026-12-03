"""Release 0.8.4, DEF-49 and DEF-50: screenshot the HTML files of test_render_pages_084.py in
Microsoft Edge (Playwright) with a repository's own static files, at 1366 and 390 px, and say
whether a page is wider than the screen. The "before" pictures used the static files of 24716df
(git archive), the "after" pictures those of 484200d.

    <walk's Playwright venv>\\Scripts\\python.exe -I shoot_pages_084.py <folder with the .html
        files> <repository folder, or a folder holding its static\\ files>
"""
import mimetypes
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

folder, repo = Path(sys.argv[1]), Path(sys.argv[2])
BASE = "http://algoguard.test"


def serve(route):
    path = route.request.url[len(BASE):].split("?")[0]
    if path.startswith("/static/"):
        file = repo / path.lstrip("/")
        if file.is_file():
            kind = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
            return route.fulfill(status=200, body=file.read_bytes(), content_type=kind)
        return route.fulfill(status=404, body="")
    page_file = folder / path.lstrip("/")
    if page_file.is_file():
        return route.fulfill(status=200, body=page_file.read_bytes(),
                             content_type="text/html; charset=utf-8")
    return route.fulfill(status=404, body="")


with sync_playwright() as play:
    browser = play.chromium.launch(channel="msedge")
    for width, label in ((1366, "desktop"), (390, "phone")):
        page = browser.new_page(viewport={"width": width, "height": 900})
        page.route(f"{BASE}/**", serve)
        for html in sorted(folder.glob("*.html")):
            page.goto(f"{BASE}/{html.name}")
            page.wait_for_timeout(500)
            wide = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
            target = folder / f"{label}-{html.stem}.png"
            panel = page.locator(".type-estimates-panel")
            if panel.count():
                panel.first.scroll_into_view_if_needed()
                panel.first.screenshot(path=str(folder / f"{label}-{html.stem}-panel.png"))
            page.screenshot(path=str(target), full_page=True)
            print(label, html.name, "page wider than the screen:", wide)
        page.close()
    browser.close()
