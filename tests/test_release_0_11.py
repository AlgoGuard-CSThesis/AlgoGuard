"""Release 0.11: the CSV paste box on Manual Prediction (cloud and local mode), and patch updates
in the AlgoGuard window (launcher_update.py; see the tests further down)."""
import re
import types

import pytest

import launcher_core as core
import launcher_update as update
from tests.cloud_support import signed_in
from tests.test_launcher import _window_module, tk_root  # noqa: F401  (fixture)
from tests.test_launcher_update import RELEASE_A, RELEASE_B, B, FakeGitHub, installed


def _check_paste_box(page):
    box = re.search(r'<textarea[^>]*id="csvPaste"[^>]*>', page)
    assert box and "name=" not in box[0]  # never sent with the form
    assert re.search(r'<button[^>]*id="csvPasteFill"[^>]*type="button"', page)
    before = page[:page.index("function csvPasteFill(")]
    opening = before.rindex("<script")
    # The script holding the paste code carries the page's nonce, so it runs under the CSP.
    assert before.startswith("<script nonce=", opening) and "</script>" not in before[opening:]


def test_cloud_manual_prediction_has_the_paste_box(cloud):
    page = signed_in(cloud.app).get("/simulation").get_data(as_text=True)
    _check_paste_box(page)


def test_local_manual_prediction_has_the_paste_box(authenticated_client, trained_bundle):
    from services import database_service as db
    from services.deployment_service import deploy_model

    with db.get_connection() as connection:
        model_id = connection.execute(
            "SELECT model_id FROM detection_model WHERE run_id = ? AND model_name = ?",
            (trained_bundle["run_id"], "Stacking Ensemble"),
        ).fetchone()["model_id"]
    deploy_model(model_id, 1)
    _check_paste_box(authenticated_client.get("/simulation").get_data(as_text=True))


@pytest.fixture()
def window(tmp_path, monkeypatch, tk_root):  # noqa: F811
    module = _window_module()
    monkeypatch.setattr(core, "port_in_use", lambda port: False)
    installed(tmp_path, RELEASE_A)
    return module, module.LauncherWindow(tk_root, tmp_path)


def test_the_window_does_not_ask_github_unless_opened_for_real(window):
    _, opened = window
    assert opened.status_labels["Updates"]["text"] == "Checked when the window opens"
    assert str(opened.buttons["update"]["state"]) == "disabled"


def test_an_available_update_enables_the_button(window):
    _, opened = window
    state = update.UpdateState("available", "0.11.1 available (you have 0.11.0): press Update",
                               update.Release("0.11.1", B))
    opened.messages.put(("update_state", state))
    opened.pump()
    assert opened.status_labels["Updates"]["text"] == state.text
    assert str(opened.buttons["update"]["state"]) == "normal"


def test_update_waits_while_algoguard_runs_outside_the_window(window, monkeypatch):
    _, opened = window
    monkeypatch.setattr(core, "port_in_use", lambda port: True)
    opened.update_status = update.UpdateState("available", "x", update.Release("0.11.1", B))
    opened.update()
    assert "Close AlgoGuard first, then press Update." in opened.log.get("1.0", "end")
    assert opened.busy is False


def test_algoguard_stopping_for_an_update_keeps_the_buttons_off(window):
    _, opened = window
    opened.updating = opened.busy = True
    opened.messages.put(("done", None))  # what the stopped AlgoGuard's reader sends
    opened.pump()
    assert opened.busy is True
    assert str(opened.buttons["setup"]["state"]) == "disabled"
    opened.messages.put(("update_failed", "Nothing was changed."))
    opened.pump()
    assert opened.busy is False and opened.updating is False


def test_closing_the_window_during_an_update_asks_first(window, monkeypatch):
    module, opened = window
    asked, destroyed = [], []
    monkeypatch.setattr(module.messagebox, "askyesno",
                        lambda title, text: asked.append(text) or False)
    opened.root = types.SimpleNamespace(destroy=lambda: destroyed.append(True))
    opened.updating = True
    opened.close()
    assert asked and "undone the next time" in asked[0] and destroyed == []


def test_a_whole_update_through_the_window(window, monkeypatch):
    module, opened = window
    github = FakeGitHub(B).add(B, {**RELEASE_B, "requirements.txt": b"flask==3.2.0\n"})
    monkeypatch.setattr(update, "fetch", github)
    pip = []

    class Pip:
        stdout = iter(["Successfully installed flask-3.2.0\n"])

        def wait(self):
            return 0

    monkeypatch.setattr(module, "_spawn", lambda command, folder: pip.append(command) or Pip())
    plan = update.plan_update(opened.folder, update.Release("0.11.1", B))
    opened.restart_after = False
    opened._run_update(plan)
    assert (opened.folder / "app.py").read_bytes() == RELEASE_B["app.py"]
    assert pip and pip[0][-2:] == ["-r", "requirements.txt"]
    assert not (opened.folder / "backups" / update.LOCK).exists()
    reopened, destroyed = [], []
    monkeypatch.setattr(module.subprocess, "Popen", lambda args, **kw: reopened.append(args))
    opened.root = types.SimpleNamespace(destroy=lambda: destroyed.append(True),
                                        after=lambda *a: None)
    opened.pump()
    assert reopened and reopened[0][1].endswith("algoguard_launcher.pyw")
    assert "--start" not in reopened[0] and destroyed == [True]


def test_packages_that_fail_put_the_old_version_back(window, monkeypatch):
    module, opened = window
    github = FakeGitHub(B).add(B, {**RELEASE_B, "requirements.txt": b"flask==3.2.0\n"})
    monkeypatch.setattr(update, "fetch", github)

    class Pip:
        def __init__(self, code):
            self.stdout, self.code = iter([]), code

        def wait(self):
            return self.code

    codes = iter([1, 0])
    monkeypatch.setattr(module, "_spawn", lambda command, folder: Pip(next(codes)))
    opened._run_update(update.plan_update(opened.folder, update.Release("0.11.1", B)))
    assert (opened.folder / "app.py").read_bytes() == RELEASE_A["app.py"]
    kind, text = opened.messages.queue[-1]
    assert kind == "update_failed" and "previous version was put back" in text
    assert not (opened.folder / "backups" / update.LOCK).exists()
