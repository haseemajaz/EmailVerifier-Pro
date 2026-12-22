"""EmailVerifier Pro v1.8 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v1.8-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v

M1: a non-finite number in an int setting crashes the app at
startup. Python's json accepts Infinity / -Infinity (and 1e400,
which parses to inf), and coerce_setting() does int(value) catching
only (TypeError, ValueError) -- int(float('inf')) raises
OverflowError, uncaught anywhere on the load path, so the window
never opens. The restore() path is worse: it overwrites the good
data file BEFORE calling load(), so a bad backup destroys the good
file and then raises.

L1: a float value for an int setting is silently truncated
(smtp_timeout 10.9 -> 10, concurrency 3.5 -> 3, no warning) -- the
same honesty class as the v1.6 L2 clamping fix, one step smaller.
Note the inconsistency: the string "10.9" is refused as invalid
with a named warning, while the number 10.9 is silently truncated.

L2: domain_stats() emits phantom Top-domains rows for dot-only
domains -- "a@." yields ("", 1) and "a@.." yields (".", 1) -- visible
on the dashboard as "Top domains: example.com (7), (1)".
"""
import importlib.util
import json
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

INT_SETTINGS = ("smtp_timeout", "dns_timeout", "dns_retries",
                "dns_port", "smtp_port", "concurrency",
                "skip_verified_days")


class TestV18NonFiniteSettings(unittest.TestCase):
    """v1.8 M1: a non-finite number must not crash startup."""

    def test_coerce_int_rejects_infinity(self):
        for key in INT_SETTINGS:
            for bad in (float("inf"), float("-inf")):
                with self.subTest(key=key, bad=bad):
                    value, valid, clamped = ev.coerce_setting(key, bad)
                    self.assertEqual(value, ev.DEFAULT_SETTINGS[key])
                    self.assertFalse(valid,
                                     "a non-finite number is not usable")
                    self.assertFalse(clamped)

    def test_coerce_int_rejects_json_1e400(self):
        # 1e400 parses to inf through json.load, so a hand-edited
        # file can carry it -- the exact shape the audit probed.
        self.assertEqual(json.loads("1e400"), float("inf"))
        value, valid, _clamped = ev.coerce_setting(
            "smtp_timeout", json.loads("1e400"))
        self.assertEqual(value, 10)
        self.assertFalse(valid)

    def test_coerce_float_rejects_huge_int(self):
        # float(10**400) raises OverflowError, just like int(inf);
        # the float branch must not crash on it either.
        value, valid, _clamped = ev.coerce_setting(
            "courtesy_delay", 10 ** 400)
        self.assertEqual(value, 1.0)
        self.assertFalse(valid)

    def test_coerce_float_infinity_is_clamped_not_a_crash(self):
        # Already honest before the fix (audit I3/V10): a float
        # Infinity clamps to the top of the range with a warning.
        # Guard it: the fix must not turn it into a crash or a
        # silent accept.
        value, valid, clamped = ev.coerce_setting(
            "courtesy_delay", float("inf"))
        self.assertEqual(value, 60.0)
        self.assertTrue(valid)
        self.assertTrue(clamped)

    def test_int_setting_hardened_against_inf(self):
        # Verifier._int_setting() has the same narrow except
        # (audit I2); no user path can reach it with an uncoerced
        # value once M1 is fixed, but it must still fall back
        # instead of raising.
        verifier = ev.Verifier(settings={"smtp_timeout": float("inf")})
        self.assertEqual(verifier._int_setting("smtp_timeout", 10), 10)

    def test_store_loads_file_with_infinity_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            with open(path, "w", encoding="utf-8") as fh:
                # json.dump writes Infinity literally (allow_nan).
                json.dump({"schema_version": ev.SCHEMA_VERSION,
                           "settings": {"smtp_timeout": float("inf"),
                                        "dns_timeout": 5},
                           "lists": [], "results": []}, fh)
            store = ev.Store(data_file=path)
        self.assertEqual(store.data["settings"]["smtp_timeout"], 10)
        self.assertIn("smtp_timeout", store.load_warning)

    def test_store_loads_file_with_1e400_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('{"schema_version": 1, '
                         '"settings": {"smtp_timeout": 1e400}, '
                         '"lists": [], "results": []}')
            store = ev.Store(data_file=path)
        self.assertEqual(store.data["settings"]["smtp_timeout"], 10)
        self.assertIn("smtp_timeout", store.load_warning)

    def test_store_loads_file_with_negative_infinity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('{"schema_version": 1, '
                         '"settings": {"concurrency": -Infinity}, '
                         '"lists": [], "results": []}')
            store = ev.Store(data_file=path)
        self.assertEqual(store.data["settings"]["concurrency"], 3)
        self.assertIn("concurrency", store.load_warning)

    def test_restore_of_infinity_backup_leaves_good_file_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            store = ev.Store(data_file=path)
            store.data["lists"] = [
                ev.new_list("Original", ["a@example.com"])]
            store.save()
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write('{"schema_version": 1, '
                         '"settings": {"smtp_timeout": Infinity}, '
                         '"lists": [], "results": []}')
            with self.assertRaises(ValueError):
                store.restore(bad)
            # The good file must still be the good file: the
            # list survives on disk and in memory, and no safety
            # copy was needed because nothing was overwritten.
            reread = ev.Store(data_file=path)
            self.assertEqual(len(reread.data["lists"]), 1)
            self.assertEqual(reread.data["lists"][0]["name"], "Original")
            self.assertEqual(store.data["settings"]["smtp_timeout"], 10)


class TestV18FloatTruncation(unittest.TestCase):
    """v1.8 L1: truncating a float int setting must be reported."""

    def test_coerce_int_reports_float_truncation(self):
        for key, raw, expected in (("smtp_timeout", 10.9, 10),
                                   ("concurrency", 3.5, 3),
                                   ("dns_timeout", 5.1, 5)):
            with self.subTest(key=key, raw=raw):
                value, valid, clamped = ev.coerce_setting(key, raw)
                self.assertEqual(value, expected)
                self.assertTrue(valid)
                self.assertTrue(clamped,
                                "a changed stored value must be reported")

    def test_coerce_int_integral_float_is_not_reported(self):
        # 10.0 is already 10: no change, no noise.
        value, valid, clamped = ev.coerce_setting("smtp_timeout", 10.0)
        self.assertEqual(value, 10)
        self.assertTrue(valid)
        self.assertFalse(clamped)

    def test_load_warning_names_truncated_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema_version": ev.SCHEMA_VERSION,
                           "settings": {"smtp_timeout": 10.9,
                                        "dns_timeout": 5},
                           "lists": [], "results": []}, fh)
            store = ev.Store(data_file=path)
        self.assertEqual(store.data["settings"]["smtp_timeout"], 10)
        self.assertIn("smtp_timeout", store.load_warning)
        self.assertIn("truncat", store.load_warning.lower())

    def test_string_float_is_still_refused(self):
        # The inconsistency the audit names: "10.9" is refused
        # with a named warning. The fix must not change that.
        value, valid, clamped = ev.coerce_setting("smtp_timeout", "10.9")
        self.assertEqual(value, 10)
        self.assertFalse(valid)
        self.assertFalse(clamped)


class TestV18DotOnlyDomains(unittest.TestCase):
    """v1.8 L2: dot-only domains must not appear in Top domains."""

    def test_domain_stats_skips_dot_only_domains(self):
        self.assertEqual(ev.domain_stats([{"email": "a@."}]), [])
        self.assertEqual(ev.domain_stats([{"email": "a@.."}]), [])
        self.assertEqual(
            ev.domain_stats([{"email": "a@."}, {"email": "a@.."},
                             {"email": "a@example.com"}]),
            [("example.com", 1)])

    def test_domain_stats_keeps_normal_domains(self):
        self.assertEqual(
            ev.domain_stats([{"email": "a@example.com"},
                             {"email": "b@example.com."},
                             {"email": "c@other.org"}]),
            [("example.com", 2), ("other.org", 1)])


if __name__ == "__main__":
    unittest.main()
