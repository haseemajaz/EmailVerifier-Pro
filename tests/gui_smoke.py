"""GUI smoke test: build the real window headlessly (xvfb in CI),
cycle every tab, toggle theme, open key dialogs, assert tab and
dialog content -- not just that the window builds.
No network, no sending, temp data."""
import importlib.util
import os
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "emailverifier", os.path.join(ROOT, "emailverifier-pro.py"))
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)
assert ev.tk is not None, "Tkinter unavailable"

tmp = tempfile.mkdtemp()
ev.DATA_FILE = os.path.join(tmp, "emailverifier_data.json")
app = ev.App()
app.update_idletasks()
app.update()

# 5 tabs, each with content.
tabs = app.nb.tabs()
assert len(tabs) == 5, f"expected 5 tabs, got {len(tabs)}"
for tab in tabs:
    app.nb.select(tab)
    app.update()
    frame = app.nametowidget(tab)
    assert frame.winfo_children(), f"tab {tab} is empty"

# Dashboard content exists and reports the empty state honestly.
assert hasattr(app, "dash_total_label")
assert "Results stored: 0" in app.dash_total_label.cget("text")
assert hasattr(app, "dash_stats_text")

# Theme toggle both ways keeps the window usable, and the
# Settings theme picker follows the active theme (L2).
app._toggle_theme()
app.update()
assert app._theme == "Dark"
assert app._theme_var.get() == "Dark", "theme picker did not follow Ctrl+T"
app._toggle_theme()
app.update()
assert app._theme == "Light"
assert app._theme_var.get() == "Light"

# Bulk buttons are all disabled while idle (L8), and the
# progress bar exists (M9).
assert str(app.bulk_pause_btn.cget("state")) == "disabled"
assert str(app.bulk_resume_btn.cget("state")) == "disabled"
assert str(app.bulk_stop_btn.cget("state")) == "disabled"
assert hasattr(app, "bulk_progress")
assert hasattr(app, "verify_cancel_btn")
assert str(app.verify_cancel_btn.cget("state")) == "disabled"

# Sort is stable: equal keys keep their original row order.
frame, tree = app._make_tree(app.tab_dash, [
    ("name", "Name", 100, "w", True), ("n", "N", 50, "e", False)])
for name, n in (("b", "1"), ("a", "2"), ("a", "3"), ("c", "4")):
    tree.insert("", "end", values=(name, n))
app._sort_tree(tree, "name")
assert [tree.set(i, "n") for i in tree.get_children("")] == \
    ["2", "3", "1", "4"], "sort is not stable on equal keys"
# Clicking the same heading again reverses, with an arrow (L4).
# Equal keys keep their original order even in reverse (stable sort).
app._sort_tree(tree, "name")
assert [tree.set(i, "n") for i in tree.get_children("")] == \
    ["4", "1", "2", "3"], "second click did not reverse the sort"
assert tree.heading("name")["text"].endswith("\u25bc"), "no descending arrow"
frame.destroy()

# Dialogs open with content and close cleanly.
for opener in (app._show_about, app._show_responsible_use):
    before = set(app.winfo_children())
    ev.messagebox.showinfo = lambda *a, **k: None
    opener()
    app.update()
    # showinfo dialogs are native; nothing new is expected in children.

# Seed data so the trees populate.
app.store.data["lists"] = [ev.new_list("Friends", ["a@example.com"])]
app.store.data["results"] = [{
    "email": "a@example.com", "verdict": "Valid",
    "reason_code": "smtp_250", "reason": "accepted", "smtp_code": 250,
    "mx_host": "mail.example.com", "duration_ms": 5,
    "checked_at": "2026-12-15 04:00:00", "checks": {"syntax": True}}]
app.refresh_all()
app.update()
assert app.list_tree.get_children(), "list tree empty after adding one"
assert app.result_tree.get_children(), "result tree empty after adding one"
assert "Results stored: 1" in app.dash_total_label.cget("text")
# Empty-state labels hide once their tables have rows (L6), and
# verdict rows carry a per-verdict tag (M12).
assert not app._lists_empty_label.winfo_ismapped(), \
    "lists empty label still visible under populated table"
assert not app._results_empty_label.winfo_ismapped(), \
    "results empty label still visible under populated table"
assert app.result_tree.tag_has("Valid", "r0"), "Valid row has no verdict tag"
# List shows last-verified columns (L9) -- empty until verified.
assert app.list_tree.set(app.list_tree.get_children()[0], "last_verified") == "-"

# Result detail dialog opens for a double-click selection.
app.result_tree.selection_set("r0")
app._show_result_detail()
app.update()
dialogs = [w for w in app.winfo_children()
           if w.winfo_class() == "Toplevel"]
assert dialogs, "result detail opened no dialog"
dialogs[0].destroy()
app.update()

# Settings save round-trips the probe sender validation.
app.nb.select(4)
app.update()
app._setting_vars["probe_sender"].set("not-an-email")
ev.messagebox.showwarning = lambda *a, **k: None
ev.messagebox.showinfo = lambda *a, **k: None
app._save_settings()
assert app.settings["probe_sender"] != "not-an-email", \
    "invalid probe sender was saved"
app._setting_vars["probe_sender"].set("verify@example.com")
app._save_settings()
assert app.settings["probe_sender"] == "verify@example.com"
# New v1.1 settings save and clamp (smtp_port, skip days).
app._setting_vars["smtp_port"].set("587")
app._setting_vars["skip_verified_days"].set("45")
app._save_settings()
assert app.settings["smtp_port"] == 587
assert app.settings["skip_verified_days"] == 45
assert app.settings["use_starttls"] is False
app._starttls_var.set(True)
app._save_settings()
assert app.settings["use_starttls"] is True
app._setting_vars["smtp_port"].set("99999")
app._save_settings()
assert app.settings["smtp_port"] == 65535, "smtp_port was not clamped"

# v1.2: numeric-column sort is per cell, blanks last in both
# directions (M8) -- one blank SMTP cell must not force the
# whole column to sort lexicographically.
frame2, tree2 = app._make_tree(app.tab_dash, [
    ("smtp", "SMTP", 80, "e", True)])
for code in ("250", "", "550"):
    tree2.insert("", "end", values=(code,))
app._sort_tree(tree2, "smtp")
assert [tree2.set(i, "smtp") for i in tree2.get_children("")] == \
    ["250", "550", ""], "numeric sort must put blanks last ascending"
app._sort_tree(tree2, "smtp")
assert [tree2.set(i, "smtp") for i in tree2.get_children("")] == \
    ["550", "250", ""], "numeric sort must put blanks last descending"
frame2.destroy()

# v1.2: dashboard checklist first line is always done (L4),
# and the verdict breakdown has a text bar (C).
assert "[x] App started" in app.dash_checklist.cget("text"), \
    "checklist first line must always be checked"
app.refresh_all()
app.update()
assert "\u2588" in app.dash_stats_text.get("1.0", "end"), \
    "dashboard verdict breakdown has no bar"

# v1.2: view-addresses dialog has scrollbars (L2).
app.list_tree.selection_set(app.list_tree.get_children()[0])
app._view_list_addresses()
app.update()
dialogs = [w for w in app.winfo_children()
           if w.winfo_class() == "Toplevel"]
assert dialogs, "view-addresses opened no dialog"


def _has_scrollbar(widget):
    if widget.winfo_class() == "TScrollbar":
        return True
    return any(_has_scrollbar(child) for child in widget.winfo_children())


assert _has_scrollbar(dialogs[0]), "view-addresses dialog has no scrollbar"
dialogs[0].destroy()
app.update()

# v1.2: settings wheel scrolling is bound on the inner
# children too (L3), not only on the canvas.
def _find_entries(widget):
    found = []
    if widget.winfo_class() == "TEntry":
        found.append(widget)
    for child in widget.winfo_children():
        found.extend(_find_entries(child))
    return found


settings_entries = _find_entries(app.tab_settings)
assert settings_entries, "no settings entries found"
assert settings_entries[0].bind("<MouseWheel>"), \
    "settings entry has no wheel binding"

# v1.2: theme toggle survives a failing save (L11).
_real_save = app.store.save


def _failing_save(*_a, **_k):
    raise OSError("read-only data file")


app.store.save = _failing_save
try:
    app._toggle_theme()
    app.update()
    assert app._theme == "Dark", "theme change was lost on save failure"
finally:
    app.store.save = _real_save
app._toggle_theme()
app.update()
assert app._theme == "Light"

# v1.2: DNS port setting saves and clamps (L6).
app._setting_vars["dns_port"].set("5353")
app._save_settings()
assert app.settings["dns_port"] == 5353
app._setting_vars["dns_port"].set("99999")
app._save_settings()
assert app.settings["dns_port"] == 65535, "dns_port was not clamped"

# v1.3: dashboard verdict bars are verdict-coloured (L7) -- one
# tag per verdict, in both themes.
for verdict in ("Valid", "Invalid", "Risky", "Disposable", "Unknown",
                "Role", "Free"):
    app.store.data["results"].append({
        "email": f"seed-{verdict.lower()}@example.com", "verdict": verdict,
        "reason_code": "smtp_250", "reason": "seeded", "smtp_code": 250,
        "mx_host": "mail.example.com", "duration_ms": 5,
        "checked_at": "2026-12-15 04:00:00", "checks": {"syntax": True}})
app.refresh_all()
app.update()
for verdict in ("Valid", "Invalid", "Risky", "Disposable", "Unknown",
                "Role", "Free"):
    assert app.dash_stats_text.tag_ranges(verdict), \
        f"dashboard bar has no {verdict} colour tag"
# ... and the tag colour is the verdict colour, not plain white.
assert app.dash_stats_text.tag_cget("Valid", "foreground") == \
    ev.VERDICT_COLOURS["Valid"], "dashboard Valid bar is not verdict-coloured"
app._toggle_theme()
app.update()
assert app.dash_stats_text.tag_cget("Valid", "foreground") == \
    ev.VERDICT_COLOURS_DARK["Valid"], \
    "dashboard Valid bar is not verdict-coloured in Dark mode"
app._toggle_theme()
app.update()
assert app._theme == "Light"

# v1.3: single verifies share one Verifier per app session (M3),
# rebuilt when the settings change.
first = app._get_single_verifier()
assert app._get_single_verifier() is first, \
    "single verifies must share one Verifier instance"
app.settings["dns_server"] = "1.1.1.1"
assert app._get_single_verifier() is not first, \
    "a settings change must rebuild the shared Verifier"
app.settings["dns_server"] = "8.8.8.8"

# v1.3: open dialogs re-theme on toggle (L6).
app.result_tree.selection_set("r0")
app._show_result_detail()
app.update()
dialogs = [w for w in app.winfo_children()
           if w.winfo_class() == "Toplevel"]
assert dialogs, "result detail opened no dialog"


def _find_text(widget):
    if widget.winfo_class() == "Text":
        return widget
    for child in widget.winfo_children():
        found = _find_text(child)
        if found is not None:
            return found
    return None


dlg_text = _find_text(dialogs[0])
assert dlg_text is not None, "result detail dialog has no text widget"
assert dlg_text.cget("bg") == ev.THEMES["Light"]["surface"]
app._toggle_theme()
app.update()
assert app._theme == "Dark"
assert dlg_text.cget("bg") == ev.THEMES["Dark"]["surface"], \
    "open dialog did not re-theme on toggle"
app._toggle_theme()
app.update()
assert app._theme == "Light"
assert dlg_text.cget("bg") == ev.THEMES["Light"]["surface"]
dialogs[0].destroy()
app.update()

# v1.3: Settings buttons are pinned below the canvas and visible
# at 900x600 (L8).
app.geometry("900x600")
app.update()
save_btn = app._settings_save_btn
btn_bottom = (save_btn.winfo_rooty() - app.winfo_rooty()
              + save_btn.winfo_height())
assert btn_bottom <= 600, \
    f"Save settings button is clipped at 900x600 (bottom {btn_bottom})"
app.geometry("980x640")
app.update()

# v1.3: closing mid-bulk must not lose results the workers already
# finished (M6). A slow fake verifier keeps probes in flight; the
# merge runs without any update() marshalling the results first,
# so only the close-time merge can save them.
import time as _time2

_bulk_before = len(app.store.data["results"])


class _SlowBulkVerifier:
    def __init__(self, settings=None):
        pass

    def verify(self, addr):
        _time2.sleep(0.3)
        return {"email": addr, "verdict": "Valid",
                "reason_code": "smtp_250", "reason": "ok",
                "smtp_code": 250, "mx_host": "mx.example.com",
                "duration_ms": 300, "checks": {"syntax": True},
                "checked_at": "2026-12-15 20:00:00"}


_real_verifier2 = ev.Verifier
ev.Verifier = _SlowBulkVerifier
try:
    app._start_bulk(["m6a@example.com", "m6b@example.com",
                     "m6c@example.com"], source="smoke")
    _deadline = _time2.time() + 5.0
    while len(app.bulk.results) < 2 and _time2.time() < _deadline:
        _time2.sleep(0.05)
    assert len(app.bulk.results) >= 2, "slow bulk produced no results"
    # No app.update() here on purpose: _on_bulk_result callbacks
    # are still queued, so the store has none of these yet.
    assert len(app.store.data["results"]) == _bulk_before, \
        "test setup leaked an update() before the merge"
    app._finish_bulk_on_close()
    assert len(app.store.data["results"]) >= _bulk_before + 2, \
        "close-time merge lost results the workers had finished"
    app.store.save()
    reopened = ev.Store()
    assert len(reopened.data["results"]) >= _bulk_before + 2, \
        "merged results were not persisted to the data file"
    # Queued _on_bulk_result callbacks must not duplicate the
    # merged rows when the loop next runs.
    app.update()
    assert len(app.store.data["results"]) == \
        len(reopened.data["results"]), \
        "queued bulk callbacks duplicated merged results"
finally:
    ev.Verifier = _real_verifier2

# v1.6: a trailing-dot address stored in a list must filter like
# the plain address (L1). Seeded raw -- as an old or hand-edited
# file would hold it, bypassing new_list() normalisation -- so
# this tests the filter path itself, not just the import path.
app.store.data["lists"] = [{
    "id": "work16", "name": "Work",
    "emails": ["a@example.com", "b@example.com", "sara@example.com."],
    "created": "", "duplicates_removed": 0, "last_verified": "",
    "last_counts": {}}]
app.nb.select(2)
app.update()
app.list_tld_var.set("com")
app.update()
_work_rows = app.list_tree.get_children("")
assert _work_rows, "Work list vanished under a 'com' filter"
assert app.list_tree.set(_work_rows[0], "count") == "3", \
    "trailing-dot address hidden by the 'com' filter (L1)"
app.list_tld_var.set("")
app.update()

# v1.6: an out-of-range numeric setting must be reported, and the
# entry must show what was actually saved (L2).
app._setting_vars["smtp_timeout"].set("9999")
app._setting_vars["courtesy_delay"].set("999")
app._save_settings()
assert app.settings["smtp_timeout"] == 120
assert app.settings["courtesy_delay"] == 60.0
assert app._setting_vars["smtp_timeout"].get() == "120", \
    "entry still shows the un-clamped value after save (L2)"
assert app._setting_vars["courtesy_delay"].get() == "60.0", \
    "entry still shows the un-clamped value after save (L2)"
app._setting_vars["smtp_timeout"].set("10")
app._setting_vars["courtesy_delay"].set("1.0")
app._save_settings()
assert app.settings["smtp_timeout"] == 10
assert app.settings["courtesy_delay"] == 1.0

# v1.2: closing mid-probe must not raise and must not append
# after the save (M6). A slow fake verifier keeps the single
# thread in flight while the window closes.
import threading as _threading
import time as _time

_thread_errors = []
_real_excepthook = _threading.excepthook
_threading.excepthook = lambda args: _thread_errors.append(args)


class _SlowVerifier:
    def __init__(self, settings=None):
        pass

    def verify(self, addr):
        _time.sleep(0.4)
        return {"email": addr, "verdict": "Valid",
                "reason_code": "smtp_250", "reason": "ok",
                "smtp_code": 250, "mx_host": "mx.example.com",
                "duration_ms": 400, "checks": {"syntax": True},
                "checked_at": "2026-12-15 20:00:00"}


_real_verifier = ev.Verifier
ev.Verifier = _SlowVerifier
try:
    app.verify_entry.delete(0, "end")
    app.verify_entry.insert(0, "sara@example.com")
    app._verify_single()
    # v1.3: a second Verify click while a probe runs says so (L12).
    app._verify_single()
    assert "Already checking" in app.verify_result_label.cget("text"), \
        "second Verify click gave no feedback"
    app._on_close()
finally:
    ev.Verifier = _real_verifier
    _threading.excepthook = _real_excepthook
_time.sleep(0.6)
assert not _thread_errors, \
    f"worker thread raised after close: {_thread_errors}"
# v1.4: closing mid-single-verify must not lose the finished
# result (M2). The slow probe completes during the close join,
# so only the close-time merge can have saved it -- the
# _on_single_done callback was discarded on close.
_reopened = ev.Store()
assert any(r.get("email") == "sara@example.com"
           for r in _reopened.data["results"]), \
    "close mid-single-verify lost the finished result (M2)"
# A bulk-done callback queued before close must also be safe.
app._on_bulk_done({"total": 0, "done": 0, "duplicates": 0,
                   "stopped": True, "counts": {}})

try:
    app.destroy()
except Exception:
    pass  # _on_close already destroyed the window (M6)

# v1.4: close must still return promptly when the single probe
# never finishes (M2) -- the join is a budget, not a wait for
# the probe. A fresh window, since the first was destroyed.
import time as _time3
tmp2 = tempfile.mkdtemp()
ev.DATA_FILE = os.path.join(tmp2, "emailverifier_data.json")


class _NeverVerifier:
    def __init__(self, settings=None):
        pass

    def verify(self, addr):
        _time3.sleep(30)
        return {"email": addr, "verdict": "Valid",
                "reason_code": "smtp_250", "reason": "ok",
                "smtp_code": 250, "mx_host": "mx.example.com",
                "duration_ms": 30000, "checks": {"syntax": True},
                "checked_at": "2026-12-15 20:00:00"}


_real_verifier3 = ev.Verifier
ev.Verifier = _NeverVerifier
try:
    app2 = ev.App()
    app2.update_idletasks()
    app2.verify_entry.delete(0, "end")
    app2.verify_entry.insert(0, "never@example.com")
    app2._verify_single()
    _t0 = _time3.time()
    app2._on_close()
    _elapsed = _time3.time() - _t0
    assert _elapsed < 10, \
        f"close waited {_elapsed:.1f}s for a probe that never finishes"
    _reopened2 = ev.Store()
    assert not any(r.get("email") == "never@example.com"
                   for r in _reopened2.data["results"]), \
        "a probe that never finished must not leave a result behind"
finally:
    ev.Verifier = _real_verifier3
    try:
        app2.destroy()
    except Exception:
        pass

print("GUI smoke OK: 5 tabs cycled, theme toggled, sort stable, "
      "trees populated, result detail opened, settings validated")

# v1.8 M1 -- the app must START with a hand-edited data file
# carrying a non-finite number, with defaults + a named warning,
# instead of exiting on an uncaught OverflowError before the
# window ever opens. The startup warning dialog is modal, so
# record it instead of showing it.
try:
    app.destroy()
except Exception:
    pass
with open(ev.DATA_FILE, "w", encoding="utf-8") as _fh:
    _fh.write('{"schema_version": 1, '
              '"settings": {"smtp_timeout": Infinity}, '
              '"lists": [], "results": []}')
_warnings = []
_real_showwarning = ev.messagebox.showwarning
ev.messagebox.showwarning = lambda title, msg: _warnings.append((title, msg))
try:
    app3 = ev.App()
    app3.update_idletasks()
    app3.update()
    assert app3.settings["smtp_timeout"] == 10, \
        "a non-finite smtp_timeout must fall back to the default"
    assert "smtp_timeout" in app3.store.load_warning, \
        "the load warning must name the bad setting"
    assert _warnings and "smtp_timeout" in _warnings[0][1], \
        "the startup warning dialog must name the bad setting"
finally:
    ev.messagebox.showwarning = _real_showwarning
    try:
        app3.destroy()
    except Exception:
        pass

print("GUI smoke OK: bad-data startup opens with defaults + warning")

# v1.9 M1 -- the same bad-data startup check for the one decimal
# setting: the v1.8 L1 fix added an unguarded int(value) to the
# load warning classification, so courtesy_delay Infinity crashed
# load() with OverflowError before the window ever opened. It
# must clamp to the top of its range with a named warning
# instead, like coerce_setting() already reported it.
with open(ev.DATA_FILE, "w", encoding="utf-8") as _fh:
    _fh.write('{"schema_version": 1, '
              '"settings": {"courtesy_delay": Infinity}, '
              '"lists": [], "results": []}')
_warnings = []
_real_showwarning = ev.messagebox.showwarning
ev.messagebox.showwarning = lambda title, msg: _warnings.append((title, msg))
try:
    app4 = ev.App()
    app4.update_idletasks()
    app4.update()
    assert app4.settings["courtesy_delay"] == 60.0, \
        "a non-finite courtesy_delay must clamp to the top of its range"
    assert "courtesy_delay" in app4.store.load_warning, \
        "the load warning must name the bad setting"
    assert _warnings and "courtesy_delay" in _warnings[0][1], \
        "the startup warning dialog must name the bad setting"
finally:
    ev.messagebox.showwarning = _real_showwarning
    try:
        app4.destroy()
    except Exception:
        pass

print("GUI smoke OK: bad-data float startup clamps with a warning")
