"""EmailVerifier Pro v1.5 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v1.5-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v

L1: a trailing dot in the Lists TLD filter matches nothing --
filter_by_tld() strips leading dots only, so "com." / ".com." /
"com.." / "COM." never equal tld_of()'s dot-free label and the list
silently vanishes from the Lists tab.
"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_app():
    spec = importlib.util.spec_from_file_location(
        "emailverifier", os.path.join(ROOT, "emailverifier-pro.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load_app()

EMAILS = ["a@example.com", "b@example.org", "c@mail.example.com"]


class TestV15TldFilterTrailingDot(unittest.TestCase):
    """v1.5 L1: trailing-dot TLD filter forms must filter like "com"."""

    def test_trailing_dot(self):
        self.assertEqual(ev.filter_by_tld(EMAILS, "com."),
                         ["a@example.com", "c@mail.example.com"])

    def test_leading_and_trailing_dots(self):
        self.assertEqual(ev.filter_by_tld(EMAILS, ".com."),
                         ["a@example.com", "c@mail.example.com"])

    def test_double_trailing_dot(self):
        self.assertEqual(ev.filter_by_tld(EMAILS, "com.."),
                         ["a@example.com", "c@mail.example.com"])

    def test_uppercase_trailing_dot(self):
        self.assertEqual(ev.filter_by_tld(EMAILS, "COM."),
                         ["a@example.com", "c@mail.example.com"])

    def test_blank_input_still_returns_everything(self):
        self.assertEqual(ev.filter_by_tld(EMAILS, ""), EMAILS)
        self.assertEqual(ev.filter_by_tld(EMAILS, "   "), EMAILS)
        self.assertEqual(ev.filter_by_tld(EMAILS, "..."), EMAILS)


if __name__ == "__main__":
    unittest.main()
