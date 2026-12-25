"""EmailVerifier Pro v2.0 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v2.0-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v

L1: a rejected SMTP greeting is reported as the opaque token
`bad_banner`. SmtpProbe.probe() parses the greeting code and throws
it away: any code >= 400 returns error="bad_banner", and
verify() finishes Unknown / smtp_error with the reason "SMTP probe
to mx.example.com failed (bad_banner) -- inconclusive." A 421
"Service not available" greeting (transient -- retry later) and a
554 "No SMTP service here" greeting (permanent) produce the
byte-identical result, and the banner text is never stored in the
result -- not in the detail dialog, not in the CSV export -- so the
user cannot tell whether to re-check the address later or give up
on that MX.
"""
import importlib.util
import io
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


class FakeSmtpSocket:
    """TCP socket fake driven by a script of reply lines."""

    def __init__(self, script):
        self.script = list(script)
        self.sent = []
        self.connected_to = None

    def settimeout(self, _timeout):
        pass

    def connect(self, addr):
        self.connected_to = addr

    def sendall(self, data):
        self.sent.append(data.decode("ascii", "replace").strip())

    def makefile(self, _mode):
        return io.BytesIO(("\r\n".join(self.script) + "\r\n").encode("ascii"))

    def close(self):
        pass


class FakeDns:
    """DNS fake: example.com has one MX host, no TXT records."""

    def __init__(self):
        self.mx_calls = []

    def get_mx(self, domain):
        self.mx_calls.append(domain)
        return (["mx.example.com"], False)

    def get_mx_info(self, domain):
        hosts, fallback = self.get_mx(domain)
        return hosts, fallback, False

    def get_txt(self, _domain):
        return []


def _verifier_with_script(script):
    """A Verifier whose probe is a real SmtpProbe fed by a fake socket."""
    holder = {}

    def factory(host):
        sock = FakeSmtpSocket(script)
        holder["sock"] = sock
        return ev.SmtpProbe(host, socket_factory=lambda: sock)

    return ev.Verifier(settings={}, dns_client=FakeDns(),
                        probe_factory=factory), holder


class TestV20Greeting421(unittest.TestCase):
    """v2.0 L1: a 421 greeting is transient -- say so, keep the banner."""

    def test_probe_carries_421_code(self):
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(
                                 ["421 Service not available, closing "
                                  "transmission channel"]))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["error"], "smtp_greeting_421")
        self.assertEqual(result["smtp_code"], 421)
        self.assertIn("421", result["banner"])
        self.assertIn("Service not available", result["banner"])

    def test_verify_421_is_unknown_with_transient_reason(self):
        verifier, _holder = _verifier_with_script(
            ["421 Service not available, closing transmission channel"])
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_greeting_421")
        self.assertEqual(result["smtp_code"], 421)
        self.assertIn("temporarily", result["reason"])
        self.assertIn("re-check", result["reason"])
        self.assertIn("Service not available", result["reason"])
        self.assertIn("Service not available", result.get("banner", ""))

    def test_verify_421_reason_differs_from_554(self):
        verifier_421, _h = _verifier_with_script(
            ["421 Service not available, closing transmission channel"])
        verifier_554, _h = _verifier_with_script(["554 No SMTP service here"])
        reason_421 = verifier_421.verify("sara@example.com")["reason"]
        reason_554 = verifier_554.verify("sara@example.com")["reason"]
        self.assertNotEqual(reason_421, reason_554)


class TestV20Greeting554(unittest.TestCase):
    """v2.0 L1: a 554 greeting is permanent -- say so, keep the banner."""

    def test_probe_carries_554_code(self):
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(
                                 ["554 No SMTP service here"]))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["error"], "smtp_greeting_554")
        self.assertEqual(result["smtp_code"], 554)
        self.assertIn("No SMTP service here", result["banner"])

    def test_verify_554_is_unknown_with_permanent_reason(self):
        verifier, _holder = _verifier_with_script(["554 No SMTP service here"])
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_greeting_554")
        self.assertEqual(result["smtp_code"], 554)
        self.assertIn("no SMTP service", result["reason"])
        self.assertNotIn("re-check", result["reason"])
        self.assertIn("No SMTP service here", result["reason"])
        self.assertIn("No SMTP service here", result.get("banner", ""))


class TestV20GreetingMalformed(unittest.TestCase):
    """v2.0 L1: a greeting with no numeric code still reports Unknown."""

    def test_probe_malformed_greeting_keeps_bad_banner(self):
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(
                                 ["Hello there, no code at all"]))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["error"], "bad_banner")
        self.assertIsNone(result["smtp_code"])

    def test_verify_malformed_greeting_is_unknown_without_crash(self):
        verifier, _holder = _verifier_with_script(
            ["Hello there, no code at all"])
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_error")
        self.assertNotIn("bad_banner", result["reason"])


class TestV20GreetingExport(unittest.TestCase):
    """v2.0 L1: the banner text reaches the CSV export, not just the dialog."""

    def test_csv_export_carries_banner(self):
        verifier, _holder = _verifier_with_script(["554 No SMTP service here"])
        result = verifier.verify("sara@example.com")
        header, rows = ev.results_to_csv_rows([result])
        self.assertIn("banner", header)
        self.assertIn("No SMTP service here", rows[0][header.index("banner")])


if __name__ == "__main__":
    unittest.main()
