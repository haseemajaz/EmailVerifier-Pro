"""EmailVerifier Pro v1.6 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v1.6-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v

L1: a trailing-dot address stored in a list is not normalised --
tld_of() returns "" for "a@example.com.", dedupe_emails() keeps
"a@example.com" and "a@example.com." as two addresses, and
domain_stats() splits them into separate rows, so the address is
hidden by a "com" filter, counted as a different address, and split
off in Top domains. The verify path already strips the dot, so no
verdict is ever wrong; the harm is a hidden row and a duplicate
that isn't one.

L2: an out-of-range numeric setting is clamped silently -- on load
and in Settings -- with no warning, and the Settings entry still
shows the un-clamped value after "Settings saved." coerce_setting()
must distinguish "clamped" from "valid" so the load warning can
name clamped keys and _save_settings() can write the clamped value
back into the entry.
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


class TestV16TrailingDotAddress(unittest.TestCase):
    """v1.6 L1: a stored trailing-dot address must normalise."""

    def test_tld_of_strips_single_trailing_dot(self):
        self.assertEqual(ev.tld_of("a@example.com."), "com")

    def test_tld_of_keeps_double_dot_distinct(self):
        # A double dot is invalid (v1.2 M1) and must not be
        # silently repaired into a "com" address.
        self.assertEqual(ev.tld_of("a@example.com.."), "")

    def test_normalise_email_strips_single_trailing_dot(self):
        self.assertEqual(ev.normalise_email("Sara@Example.COM."),
                         "Sara@example.com")

    def test_normalise_email_keeps_double_dot_distinct(self):
        self.assertEqual(ev.normalise_email("a@example.com.."),
                         "a@example.com.")

    def test_dedupe_merges_trailing_dot_form(self):
        unique, dupes = ev.dedupe_emails(
            ["a@example.com", "a@example.com."])
        self.assertEqual(unique, ["a@example.com"])
        self.assertEqual(dupes, 1)

    def test_dedupe_keeps_double_dot_distinct(self):
        unique, dupes = ev.dedupe_emails(
            ["a@example.com", "a@example.com.."])
        self.assertEqual(len(unique), 2)
        self.assertEqual(dupes, 0)

    def test_filter_finds_trailing_dot_address(self):
        self.assertEqual(ev.filter_by_tld(["sara@example.com."], "com"),
                         ["sara@example.com."])

    def test_domain_stats_groups_trailing_dot_form(self):
        self.assertEqual(
            ev.domain_stats([{"email": "a@example.com"},
                             {"email": "b@example.com."}]),
            [("example.com", 2)])

    def test_new_list_normalises_trailing_dot(self):
        lst = ev.new_list("Work", ["a@example.com", "a@example.com."])
        self.assertEqual(lst["emails"], ["a@example.com"])
        self.assertEqual(lst["duplicates_removed"], 1)


class TestV16ClampedSettingsHonesty(unittest.TestCase):
    """v1.6 L2: clamping must be reported, not silent."""

    def test_coerce_setting_reports_clamped(self):
        cases = [
            ("smtp_timeout", 9999, 120),
            ("dns_timeout", 0, 1),
            ("dns_retries", 99, 5),
            ("concurrency", 0, 1),
            ("courtesy_delay", 999, 60.0),
            ("dns_port", 0, 1),
            ("skip_verified_days", 0, 1),
            ("smtp_port", 70000, 65535),
        ]
        for key, raw, expected in cases:
            with self.subTest(key=key, raw=raw):
                value, valid, clamped = ev.coerce_setting(key, raw)
                self.assertEqual(value, expected)
                self.assertTrue(valid, "a clamped value is still usable")
                self.assertTrue(clamped, "clamping must be reported")

    def test_coerce_setting_in_range_is_not_clamped(self):
        for key, raw in (("smtp_timeout", 10), ("dns_timeout", 5),
                         ("dns_retries", 2), ("concurrency", 3),
                         ("courtesy_delay", 1.0), ("dns_port", 53),
                         ("skip_verified_days", 30), ("smtp_port", 25)):
            with self.subTest(key=key, raw=raw):
                value, valid, clamped = ev.coerce_setting(key, raw)
                self.assertEqual(value, raw)
                self.assertTrue(valid)
                self.assertFalse(clamped)

    def test_coerce_setting_invalid_is_not_clamped(self):
        value, valid, clamped = ev.coerce_setting("smtp_timeout", "abc")
        self.assertEqual(value, 10)
        self.assertFalse(valid)
        self.assertFalse(clamped)
        _value, valid, clamped = ev.coerce_setting(
            "dns_server", "not a host!!")
        self.assertFalse(valid)
        self.assertFalse(clamped)

    def test_load_warning_names_clamped_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema_version": ev.SCHEMA_VERSION,
                           "settings": {"smtp_timeout": 9999,
                                        "dns_timeout": 5},
                           "lists": [], "results": []}, fh)
            store = ev.Store(data_file=path)
        self.assertEqual(store.data["settings"]["smtp_timeout"], 120)
        self.assertIn("smtp_timeout", store.load_warning)
        self.assertIn("clamp", store.load_warning.lower())

    def test_load_warning_silent_for_in_range_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "emailverifier_data.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema_version": ev.SCHEMA_VERSION,
                           "settings": {"smtp_timeout": 10,
                                        "dns_timeout": 5},
                           "lists": [], "results": []}, fh)
            store = ev.Store(data_file=path)
        self.assertEqual(store.load_warning, "")


if __name__ == "__main__":
    unittest.main()
