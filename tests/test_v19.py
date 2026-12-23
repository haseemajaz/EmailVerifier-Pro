"""EmailVerifier Pro v1.9 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v1.9-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v

M1: a non-finite number in the float setting crashes the app at
startup. The v1.8 L1 fix added an unguarded int(value) to
Store.load()'s warning classification: courtesy_delay Infinity /
NaN / 1e400 raises OverflowError / ValueError, uncaught anywhere
on the load path, so the window never opens. restore() is worse:
coerce_setting() accepts a non-finite float as a clamp (valid),
so validation passes, the good file is overwritten, and load()
then raises -- the same hole v1.8 M1 closed for int settings,
still open for the one float setting.

L1: the load warning calls a clamp a truncation whenever the
clamped value also has a fractional part: courtesy_delay 61.5 ->
60.0 and smtp_timeout 9999.5 -> 120 are both clamps (a truncation
would be 61.0 and 9999), but the warning files them under
"truncated to whole numbers". The GUI save dialog gets the same
case right ("Clamped to range: courtesy_delay (61.5 -> 60.0)"),
so the two paths disagree about the same change.
"""
import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_app():
    spec = importlib.util.spec_from_file_location(
        "emailverifier", os.path.join(ROOT, "emailverifier-pro.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load_app()


def _store_with_settings(tmp, settings_json):
    """Write a data file carrying raw JSON settings text, load it."""
    path = os.path.join(tmp, "emailverifier_data.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"schema_version": 1, '
                 '"settings": ' + settings_json + ', '
                 '"lists": [], "results": []}')
    return ev.Store(data_file=path)


class TestV19NonFiniteFloatSetting(unittest.TestCase):
    """v1.9 M1: a non-finite float must not crash startup."""

    def test_store_loads_file_with_infinity_float_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(
                tmp, '{"courtesy_delay": Infinity}')
        # A float Infinity clamps to the top of its range with a
        # named warning (the honest handling the v1.8 audit
        # recorded for coerce_setting); it must not crash load().
        self.assertEqual(store.data["settings"]["courtesy_delay"], 60.0)
        self.assertIn("courtesy_delay", store.load_warning)

    def test_store_loads_file_with_nan_float_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(tmp, '{"courtesy_delay": NaN}')
        self.assertEqual(store.data["settings"]["courtesy_delay"], 60.0)
        self.assertIn("courtesy_delay", store.load_warning)

    def test_store_loads_file_with_1e400_float_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(tmp, '{"courtesy_delay": 1e400}')
        self.assertEqual(store.data["settings"]["courtesy_delay"], 60.0)
        self.assertIn("courtesy_delay", store.load_warning)

    def test_store_loads_file_with_negative_infinity_float(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(
                tmp, '{"courtesy_delay": -Infinity}')
        self.assertEqual(store.data["settings"]["courtesy_delay"], 0.0)
        self.assertIn("courtesy_delay", store.load_warning)

    def test_coerce_float_infinity_still_clamps(self):
        # Guard the boundary the audit states: the fix must not
        # turn the float clamp into a refusal or a crash.
        value, valid, clamped = ev.coerce_setting(
            "courtesy_delay", float("inf"))
        self.assertEqual(value, 60.0)
        self.assertTrue(valid)
        self.assertTrue(clamped)

    def test_restore_of_infinity_float_backup_leaves_good_file_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            store = ev.Store(data_file=path)
            store.data["lists"] = [
                ev.new_list("Original", ["a@example.com"])]
            store.save()
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write('{"schema_version": 1, '
                         '"settings": {"courtesy_delay": Infinity}, '
                         '"lists": [], "results": []}')
            with self.assertRaises(ValueError):
                store.restore(bad)
            # The good file must still be the good file: the
            # list survives on disk and in memory, and no safety
            # copy was needed because nothing was overwritten.
            reread = ev.Store(data_file=path)
            self.assertEqual(len(reread.data["lists"]), 1)
            self.assertEqual(reread.data["lists"][0]["name"], "Original")
            self.assertEqual(store.data["settings"]["courtesy_delay"], 1.0)


class TestV19WarningLabels(unittest.TestCase):
    """v1.9 L1: the load warning must say clamp or truncate truthfully."""

    def test_float_clamp_is_not_called_a_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(tmp, '{"courtesy_delay": 61.5}')
        self.assertEqual(store.data["settings"]["courtesy_delay"], 60.0)
        self.assertIn("courtesy_delay", store.load_warning)
        self.assertIn("clamp", store.load_warning.lower())
        self.assertNotIn("truncat", store.load_warning.lower())

    def test_float_clamp_to_minimum_is_not_called_a_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(tmp, '{"courtesy_delay": -1.5}')
        self.assertEqual(store.data["settings"]["courtesy_delay"], 0.0)
        self.assertIn("clamp", store.load_warning.lower())
        self.assertNotIn("truncat", store.load_warning.lower())

    def test_float_clamp_just_over_the_bound_is_a_clamp(self):
        # 60.5 -> 60.0 is a clamp to the bound, not a truncation
        # to 60: the audit names this case explicitly.
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(tmp, '{"courtesy_delay": 60.5}')
        self.assertEqual(store.data["settings"]["courtesy_delay"], 60.0)
        self.assertIn("clamp", store.load_warning.lower())
        self.assertNotIn("truncat", store.load_warning.lower())

    def test_int_clamp_with_fraction_is_not_called_a_truncation(self):
        for raw, expected in ((9999.5, 120), (121.5, 120)):
            with self.subTest(raw=raw):
                with tempfile.TemporaryDirectory() as tmp:
                    store = _store_with_settings(
                        tmp, f'{{"smtp_timeout": {raw}}}')
                self.assertEqual(
                    store.data["settings"]["smtp_timeout"], expected)
                self.assertIn("clamp", store.load_warning.lower())
                self.assertNotIn("truncat", store.load_warning.lower())

    def test_pure_truncation_is_still_called_a_truncation(self):
        for raw, expected in ((10.9, 10), (120.9, 120)):
            with self.subTest(raw=raw):
                with tempfile.TemporaryDirectory() as tmp:
                    store = _store_with_settings(
                        tmp, f'{{"smtp_timeout": {raw}}}')
                self.assertEqual(
                    store.data["settings"]["smtp_timeout"], expected)
                self.assertIn("truncat", store.load_warning.lower())
                self.assertNotIn("clamp", store.load_warning.lower())

    def test_int_fraction_truncation_still_reported(self):
        # dns_port 53.5 -> 53 is a pure truncation (audit: this
        # case was already correct and must stay correct).
        with tempfile.TemporaryDirectory() as tmp:
            store = _store_with_settings(tmp, '{"dns_port": 53.5}')
        self.assertEqual(store.data["settings"]["dns_port"], 53)
        self.assertIn("truncat", store.load_warning.lower())

    def test_setting_change_kind_classifies_both_orders(self):
        # Direct check of the classifier: clamp wins when the
        # stored value is the range bound, truncation only when
        # the int conversion alone changed it.
        self.assertEqual(
            ev._setting_change_kind("courtesy_delay", 61.5, 60.0),
            "clamped")
        self.assertEqual(
            ev._setting_change_kind("smtp_timeout", 9999.5, 120),
            "clamped")
        self.assertEqual(
            ev._setting_change_kind("smtp_timeout", 10.9, 10),
            "truncated")
        self.assertEqual(
            ev._setting_change_kind("smtp_timeout", 9999, 120),
            "clamped")
        self.assertEqual(
            ev._setting_change_kind("courtesy_delay", 59.9, 59.9),
            None)


if __name__ == "__main__":
    unittest.main()
