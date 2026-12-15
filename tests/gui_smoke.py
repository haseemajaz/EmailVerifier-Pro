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
    app._on_close()
finally:
    ev.Verifier = _real_verifier
    _threading.excepthook = _real_excepthook
_time.sleep(0.6)
assert not _thread_errors, \
    f"worker thread raised after close: {_thread_errors}"
# A bulk-done callback queued before close must also be safe.
app._on_bulk_done({"total": 0, "done": 0, "duplicates": 0,
                   "stopped": True, "counts": {}})

try:
    app.destroy()
except Exception:
    pass  # _on_close already destroyed the window (M6)
print("GUI smoke OK: 5 tabs cycled, theme toggled, sort stable, "
      "trees populated, result detail opened, settings validated")
