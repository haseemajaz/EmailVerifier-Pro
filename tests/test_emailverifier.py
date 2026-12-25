"""EmailVerifier Pro unit tests (stdlib unittest, no network, no GUI).

Run: python -m unittest discover -s tests -v
The app module is loaded from path; its data-file constants are
patched to a temp directory so the real emailverifier_data.json is
never touched. DNS and SMTP are exercised through injectable fakes.
"""
import importlib.util
import io
import json
import os
import socket
import struct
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


class TempStoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._old = ev.DATA_FILE
        ev.DATA_FILE = os.path.join(self.tmp.name, "emailverifier_data.json")

    def tearDown(self):
        ev.DATA_FILE = self._old
        self.tmp.cleanup()


# ------------------------------------------------------------------
# Fakes
# ------------------------------------------------------------------
def make_dns_response(txid, qname, qtype, answers):
    """Build a minimal DNS response packet.

    answers: list of (rtype, rdata_bytes).
    """
    flags = 0x8180  # standard response, no error
    header = struct.pack(">HHHHHH", txid, flags, 1, len(answers), 0, 0)
    qname_wire = b""
    for label in qname.rstrip(".").split("."):
        encoded = label.encode("idna")
        qname_wire += struct.pack("B", len(encoded)) + encoded
    qname_wire += b"\x00"
    question = qname_wire + struct.pack(">HH", qtype, 1)
    body = header + question
    for rtype, rdata in answers:
        # Answer name: compression pointer to offset 12 (the question name).
        body += struct.pack(">HHHIH", 0xC00C, rtype, 1, 300, len(rdata)) + rdata
    return body


def mx_rdata(pref, exchange):
    wire = b""
    for label in exchange.rstrip(".").split("."):
        encoded = label.encode("ascii")
        wire += struct.pack("B", len(encoded)) + encoded
    wire += b"\x00"
    return struct.pack(">H", pref) + wire


class FakeUdpSocket:
    """UDP socket fake: replies with a canned DNS response."""

    def __init__(self, response_for):
        self.response_for = response_for  # fn(txid, qname, qtype) -> bytes
        self.sent = b""

    def settimeout(self, _timeout):
        pass

    def sendto(self, packet, _addr):
        self.sent = packet
        return len(packet)

    def recvfrom(self, _size):
        txid = struct.unpack(">H", self.sent[:2])[0]
        # Decode qname/qtype from the sent packet.
        offset = 12
        labels = []
        while self.sent[offset] != 0:
            ln = self.sent[offset]
            offset += 1
            labels.append(self.sent[offset:offset + ln].decode("ascii"))
            offset += ln
        offset += 1
        qtype = struct.unpack(">H", self.sent[offset:offset + 2])[0]
        qname = ".".join(labels)
        return self.response_for(txid, qname, qtype), ("8.8.8.8", 53)

    def close(self):
        pass


class FakeSmtpSocket:
    """TCP socket fake driven by a script of reply lines."""

    def __init__(self, script):
        self.script = list(script)  # lines the server sends, in order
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


class FakeProbe:
    """SmtpProbe stand-in: outcome chosen by address."""

    def __init__(self, main_code=250, catchall_code=550):
        self.main_code = main_code
        self.catchall_code = catchall_code
        self.calls = []

    def probe(self, email, _sender):
        self.calls.append(email)
        if email.startswith("evprobe-"):
            code = self.catchall_code
        else:
            code = self.main_code
        return {"smtp_code": code, "banner": "220 fake", "accepted": code == 250,
                "error": "", "transcript": []}


class FakeDns:
    def __init__(self, mx=None, txt=None, dmarc_txt=None, null_mx=None):
        self.mx = mx if mx is not None else {"example.com": (["mail.example.com"], False)}
        self.txt = txt if txt is not None else {}
        self.dmarc_txt = dmarc_txt if dmarc_txt is not None else {}
        self.null_mx = set(null_mx or [])
        self.mx_calls = []
        self.txt_calls = []

    def get_mx(self, domain):
        self.mx_calls.append(domain)
        return self.mx.get(domain, ([], False))

    def get_mx_info(self, domain):
        if domain in self.null_mx:
            return [], False, True
        hosts, fallback = self.get_mx(domain)
        return hosts, fallback, False

    def get_txt(self, domain):
        self.txt_calls.append(domain)
        if domain.startswith("_dmarc."):
            return self.dmarc_txt.get(domain, [])
        return self.txt.get(domain, [])


def make_verifier(main_code=250, catchall_code=550, mx=None, txt=None,
                  dmarc_txt=None, null_mx=None, **settings):
    fake_dns = FakeDns(mx=mx, txt=txt, dmarc_txt=dmarc_txt, null_mx=null_mx)
    probe = FakeProbe(main_code=main_code, catchall_code=catchall_code)
    verifier = ev.Verifier(settings=settings, dns_client=fake_dns,
                            probe_factory=lambda _host: probe)
    return verifier, fake_dns, probe


# ------------------------------------------------------------------
# Syntax
# ------------------------------------------------------------------
class TestSyntax(unittest.TestCase):
    def test_valid_simple(self):
        self.assertTrue(ev.validate_syntax("sara@example.com")[0])

    def test_valid_plus_and_dots(self):
        self.assertTrue(ev.validate_syntax("first.last+tag@mail.example.co.uk")[0])

    def test_valid_idn(self):
        ok, code, _reason = ev.validate_syntax("user@münchen.de")
        self.assertTrue(ok, code)

    def test_empty(self):
        ok, code, _r = ev.validate_syntax("")
        self.assertFalse(ok)
        self.assertEqual(code, "empty")

    def test_whitespace_only(self):
        self.assertFalse(ev.validate_syntax("   ")[0])

    def test_no_at(self):
        ok, code, _r = ev.validate_syntax("not-an-email")
        self.assertFalse(ok)
        self.assertEqual(code, "no_at")

    def test_multiple_at(self):
        ok, code, _r = ev.validate_syntax("a@b@c.com")
        self.assertFalse(ok)
        self.assertEqual(code, "multiple_at")

    def test_local_empty(self):
        ok, code, _r = ev.validate_syntax("@example.com")
        self.assertFalse(ok)
        self.assertEqual(code, "local_empty")

    def test_local_too_long(self):
        self.assertFalse(ev.validate_syntax("a" * 65 + "@example.com")[0])

    def test_local_leading_dot(self):
        ok, code, _r = ev.validate_syntax(".sara@example.com")
        self.assertFalse(ok)
        self.assertEqual(code, "local_dot")

    def test_local_trailing_dot(self):
        self.assertFalse(ev.validate_syntax("sara.@example.com")[0])

    def test_local_consecutive_dots(self):
        ok, code, _r = ev.validate_syntax("sa..ra@example.com")
        self.assertFalse(ok)
        self.assertEqual(code, "local_dot")

    def test_local_bad_char_space(self):
        self.assertFalse(ev.validate_syntax("sa ra@example.com")[0])

    def test_domain_empty(self):
        ok, code, _r = ev.validate_syntax("sara@")
        self.assertFalse(ok)
        self.assertEqual(code, "domain_empty")

    def test_domain_consecutive_dots(self):
        ok, code, _r = ev.validate_syntax("sara@example..com")
        self.assertFalse(ok)
        self.assertEqual(code, "domain_dot")

    def test_domain_no_tld(self):
        ok, code, _r = ev.validate_syntax("sara@example")
        self.assertFalse(ok)
        self.assertEqual(code, "domain_tld")

    def test_domain_tld_one_letter(self):
        self.assertFalse(ev.validate_syntax("sara@example.c")[0])

    def test_domain_tld_numeric(self):
        self.assertFalse(ev.validate_syntax("sara@example.123")[0])

    def test_domain_label_hyphen_edge(self):
        self.assertFalse(ev.validate_syntax("sara@-example.com")[0])
        self.assertFalse(ev.validate_syntax("sara@example-.com")[0])

    def test_address_too_long(self):
        self.assertFalse(ev.validate_syntax("a" * 250 + "@example.com")[0])

    def test_total_254_boundary(self):
        local = "a" * 64
        domain = "b" * 63 + "." + "c" * 63 + "." + "d" * 57 + ".com"
        addr = local + "@" + domain
        self.assertEqual(len(addr), 254)
        self.assertTrue(ev.validate_syntax(addr)[0])

    def test_split_email(self):
        self.assertEqual(ev.split_email("a@b.com"), ("a", "b.com"))
        self.assertEqual(ev.split_email("no-at"), (None, None))
        self.assertEqual(ev.split_email(123), (None, None))

    def test_normalise_email_lowercases_domain_only(self):
        self.assertEqual(ev.normalise_email("Sara@Example.COM"), "Sara@example.com")


class TestLists(unittest.TestCase):
    def test_disposable_known(self):
        self.assertTrue(ev.is_disposable("user@mailinator.com"))
        self.assertTrue(ev.is_disposable("mailinator.com"))

    def test_disposable_not_flagged(self):
        self.assertFalse(ev.is_disposable("user@example.com"))

    def test_free_known(self):
        self.assertTrue(ev.is_free_provider("user@gmail.com"))
        self.assertTrue(ev.is_free_provider("user@outlook.com"))

    def test_free_not_flagged(self):
        self.assertFalse(ev.is_free_provider("user@acme.example"))

    def test_role_known(self):
        for local in ("admin", "support", "info", "postmaster", "sales", "noreply"):
            self.assertTrue(ev.is_role_account(local + "@example.com"), local)

    def test_role_not_flagged(self):
        self.assertFalse(ev.is_role_account("sara@example.com"))

    def test_disposable_list_size(self):
        self.assertGreaterEqual(len(ev.DISPOSABLE_DOMAINS), 80)

    def test_role_list_nonempty(self):
        self.assertGreaterEqual(len(ev.ROLE_LOCALS), 20)

    def test_free_list_nonempty(self):
        self.assertGreaterEqual(len(ev.FREE_DOMAINS), 20)


class TestDedupeAndImport(unittest.TestCase):
    def test_dedupe_case_insensitive(self):
        unique, dupes = ev.dedupe_emails(["A@x.com", "a@X.com", "b@x.com"])
        self.assertEqual(unique, ["A@x.com", "b@x.com"])
        self.assertEqual(dupes, 1)

    def test_dedupe_preserves_order(self):
        unique, _d = ev.dedupe_emails(["c@x.com", "a@x.com", "c@x.com", "b@x.com"])
        self.assertEqual(unique, ["c@x.com", "a@x.com", "b@x.com"])

    def test_dedupe_skips_blanks_and_non_strings(self):
        unique, _d = ev.dedupe_emails(["", "  ", None, "a@x.com"])
        self.assertEqual(unique, ["a@x.com"])

    def test_parse_import_txt(self):
        self.assertEqual(ev.parse_import_text("a@x.com\nb@x.com\n"),
                         ["a@x.com", "b@x.com"])

    def test_parse_import_csv_email_column(self):
        text = "name,email\nSara,sara@example.com\nAhmed,ahmed@example.com\n"
        self.assertEqual(ev.parse_import_text(text),
                         ["sara@example.com", "ahmed@example.com"])

    def test_parse_import_csv_first_column_fallback(self):
        text = "sara@example.com,Sara\nahmed@example.com,Ahmed\n"
        self.assertEqual(ev.parse_import_text(text),
                         ["sara@example.com", "ahmed@example.com"])

    def test_parse_import_empty(self):
        self.assertEqual(ev.parse_import_text(""), [])
        self.assertEqual(ev.parse_import_text("   \n"), [])

    def test_tld_of(self):
        self.assertEqual(ev.tld_of("a@mail.example.co.uk"), "uk")
        self.assertEqual(ev.tld_of("example.com"), "com")
        self.assertEqual(ev.tld_of("localhost"), "")

    def test_filter_by_tld(self):
        emails = ["a@example.com", "b@example.org", "c@mail.example.com"]
        self.assertEqual(ev.filter_by_tld(emails, "com"),
                         ["a@example.com", "c@mail.example.com"])
        self.assertEqual(ev.filter_by_tld(emails, ".org"), ["b@example.org"])
        self.assertEqual(ev.filter_by_tld(emails, ""), emails)

    def test_domain_stats(self):
        results = [{"email": "a@example.com"}, {"email": "b@example.com"},
                   {"email": "c@other.org"}]
        self.assertEqual(ev.domain_stats(results),
                         [("example.com", 2), ("other.org", 1)])


class TestCsvSafety(unittest.TestCase):
    def test_formula_prefixes_quoted(self):
        for dangerous in ("=2+2", "+cmd", "-cmd", "@cmd", "\tcmd", "\rcmd"):
            self.assertTrue(ev.csv_safe(dangerous).startswith("'"),
                            dangerous)

    def test_plain_values_unchanged(self):
        self.assertEqual(ev.csv_safe("sara@example.com"), "sara@example.com")
        self.assertEqual(ev.csv_safe("Valid"), "Valid")
        self.assertEqual(ev.csv_safe(""), "")
        self.assertEqual(ev.csv_safe(None), "")

    def test_leading_space_formula_still_quoted(self):
        self.assertTrue(ev.csv_safe("  =cmd").startswith("'"))

    def test_results_csv_rows_formula_safe(self):
        results = [{"email": "=evil@example.com", "verdict": "Valid",
                    "reason_code": "smtp_250", "reason": "=bad",
                    "smtp_code": 250, "mx_host": "mx.example.com",
                    "duration_ms": 12, "checked_at": "2026-12-15 04:00:00"}]
        header, rows = ev.results_to_csv_rows(results)
        self.assertEqual(header[0], "email")
        self.assertTrue(rows[0][0].startswith("'"))
        self.assertTrue(rows[0][3].startswith("'"))

    def test_write_results_csv_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.csv")
            results = [{"email": "a@example.com", "verdict": "Valid",
                        "reason_code": "smtp_250", "reason": "ok",
                        "smtp_code": 250, "mx_host": "mx.example.com",
                        "duration_ms": 5, "checked_at": "2026-12-15 04:00:00"}]
            count = ev.write_results_csv(results, path)
            self.assertEqual(count, 1)
            with open(path, encoding="utf-8") as fh:
                self.assertIn("a@example.com", fh.read())


# ------------------------------------------------------------------
# DNS packet encode / decode
# ------------------------------------------------------------------
class TestDnsPackets(unittest.TestCase):
    def test_build_query_roundtrip_mx(self):
        packet, txid = ev.build_dns_query("example.com", ev.DNS_TYPE_MX, txid=1234)
        self.assertEqual(struct.unpack(">H", packet[:2])[0], 1234)
        # Rebuild a response from the same question and parse it.
        response = make_dns_response(1234, "example.com", ev.DNS_TYPE_MX,
                                     [(ev.DNS_TYPE_MX, mx_rdata(10, "mail.example.com"))])
        records = ev.parse_dns_response(response, ev.DNS_TYPE_MX)
        self.assertEqual(records, [(10, "mail.example.com")])

    def test_build_query_random_txid(self):
        _p1, t1 = ev.build_dns_query("example.com", ev.DNS_TYPE_A)
        _p2, t2 = ev.build_dns_query("example.com", ev.DNS_TYPE_A)
        self.assertNotEqual(t1, t2)  # random ids; collision is ~1/65536

    def test_parse_a_record(self):
        response = make_dns_response(7, "example.com", ev.DNS_TYPE_A,
                                     [(ev.DNS_TYPE_A, bytes([93, 184, 216, 34]))])
        self.assertEqual(ev.parse_dns_response(response, ev.DNS_TYPE_A),
                         [("93.184.216.34",)])

    def test_parse_txt_record(self):
        txt = b"v=spf1 include:_spf.example.com ~all"
        rdata = bytes([len(txt)]) + txt
        response = make_dns_response(9, "example.com", ev.DNS_TYPE_TXT,
                                     [(ev.DNS_TYPE_TXT, rdata)])
        self.assertEqual(ev.parse_dns_response(response, ev.DNS_TYPE_TXT),
                         [("v=spf1 include:_spf.example.com ~all",)])

    def test_parse_nxdomain_returns_empty(self):
        header = struct.pack(">HHHHHH", 5, 0x8183, 1, 0, 0, 0)
        qname = b"\x07example\x03com\x00" + struct.pack(">HH", 15, 1)
        self.assertEqual(ev.parse_dns_response(header + qname, ev.DNS_TYPE_MX), [])

    def test_parse_short_packet_raises(self):
        with self.assertRaises(ValueError):
            ev.parse_dns_response(b"\x00\x01\x02", ev.DNS_TYPE_MX)

    def test_parse_dns_error_rcode_raises(self):
        header = struct.pack(">HHHHHH", 5, 0x8182, 1, 0, 0, 0)  # SERVFAIL
        qname = b"\x07example\x03com\x00" + struct.pack(">HH", 15, 1)
        with self.assertRaises(ValueError):
            ev.parse_dns_response(header + qname, ev.DNS_TYPE_MX)

    def test_mx_sorted_by_preference(self):
        def responder(txid, qname, qtype):
            return make_dns_response(
                txid, qname, qtype,
                [(ev.DNS_TYPE_MX, mx_rdata(20, "mx2.example.com")),
                 (ev.DNS_TYPE_MX, mx_rdata(10, "mx1.example.com"))])
        client = ev.DnsClient(socket_factory=lambda: FakeUdpSocket(responder))
        hosts, fallback = client.get_mx("example.com")
        self.assertEqual(hosts, ["mx1.example.com", "mx2.example.com"])
        self.assertFalse(fallback)

    def test_mx_fallback_to_a(self):
        def responder(txid, qname, qtype):
            if qtype == ev.DNS_TYPE_MX:
                return make_dns_response(txid, qname, qtype, [])
            return make_dns_response(txid, qname, qtype,
                                     [(ev.DNS_TYPE_A, bytes([1, 2, 3, 4]))])
        client = ev.DnsClient(socket_factory=lambda: FakeUdpSocket(responder))
        hosts, fallback = client.get_mx("example.com")
        self.assertEqual(hosts, ["1.2.3.4"])
        self.assertTrue(fallback)

    def test_dns_timeout_raises_after_retries(self):
        class TimeoutSocket(FakeUdpSocket):
            def recvfrom(self, _size):
                raise socket.timeout("timed out")

        client = ev.DnsClient(timeout=1, retries=1,
                              socket_factory=lambda: TimeoutSocket(lambda *a: b""))
        with self.assertRaises(socket.timeout):
            client.query("example.com", ev.DNS_TYPE_MX)

    def test_spf_dmarc_present(self):
        spf, dmarc = ev.spf_dmarc_present(["v=spf1 -all", "other"])
        self.assertTrue(spf)
        self.assertFalse(dmarc)
        spf, dmarc = ev.spf_dmarc_present(["v=DMARC1; p=none"])
        self.assertFalse(spf)
        self.assertTrue(dmarc)


# ------------------------------------------------------------------
# SMTP parsing and probing
# ------------------------------------------------------------------
class TestSmtpParsing(unittest.TestCase):
    def test_parse_simple_reply(self):
        self.assertEqual(ev.parse_smtp_reply("250 OK"), (250, "OK"))

    def test_parse_multiline_first(self):
        self.assertEqual(ev.parse_smtp_reply("250-first line"), (250, "first line"))

    def test_parse_garbage(self):
        self.assertEqual(ev.parse_smtp_reply("hello"), (None, "hello"))

    def test_classify_250_valid(self):
        self.assertEqual(ev.classify_smtp_code(250)[0], "Valid")

    def test_classify_550_invalid(self):
        verdict, code, _r = ev.classify_smtp_code(550)
        self.assertEqual(verdict, "Invalid")
        self.assertEqual(code, "smtp_550")

    def test_classify_551_553_invalid(self):
        self.assertEqual(ev.classify_smtp_code(551)[0], "Invalid")
        self.assertEqual(ev.classify_smtp_code(553)[0], "Invalid")

    def test_classify_450_risky_greylist(self):
        verdict, code, _r = ev.classify_smtp_code(450)
        self.assertEqual(verdict, "Risky")
        self.assertEqual(code, "smtp_greylist")

    def test_classify_451_risky(self):
        self.assertEqual(ev.classify_smtp_code(451)[0], "Risky")

    def test_classify_452_risky(self):
        self.assertEqual(ev.classify_smtp_code(452)[0], "Risky")

    def test_classify_421_unknown(self):
        self.assertEqual(ev.classify_smtp_code(421)[0], "Unknown")

    def test_classify_none_unknown(self):
        self.assertEqual(ev.classify_smtp_code(None)[0], "Unknown")

    def test_probe_accepts_250(self):
        script = ["220 mx.example.com ESMTP", "250-mx.example.com",
                  "250 STARTTLS", "250 OK", "250 OK"]
        holder = {}
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: holder.setdefault(
                                 "sock", FakeSmtpSocket(script)))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["smtp_code"], 250)
        self.assertTrue(result["accepted"])
        self.assertIn("MAIL FROM:<verify@example.com>", holder["sock"].sent)

    def test_probe_rejects_550(self):
        script = ["220 mx.example.com ESMTP", "250 mx.example.com",
                  "250 OK", "550 No such user"]
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(script))
        result = probe.probe("ghost@example.com", "verify@example.com")
        self.assertEqual(result["smtp_code"], 550)
        self.assertFalse(result["accepted"])

    def test_probe_sends_quit(self):
        script = ["220 mx.example.com ESMTP", "250 mx.example.com",
                  "250 OK", "250 OK", "221 Bye"]
        holder = {}
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: holder.setdefault(
                                 "sock", FakeSmtpSocket(script)))
        probe.probe("sara@example.com", "verify@example.com")
        self.assertIn("QUIT", holder["sock"].sent)

    def test_probe_helo_fallback(self):
        script = ["220 mx.example.com ESMTP", "500 EHLO not recognised",
                  "250 mx.example.com", "250 OK", "250 OK"]
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(script))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["smtp_code"], 250)

    def test_probe_bad_banner(self):
        # v2.0 L1: only a greeting with no numeric code at all is
        # still "bad_banner" -- a numeric 4xx/5xx greeting now
        # carries its own code (see tests/test_v20.py).
        script = ["Hello there, no code at all"]
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(script))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["error"], "bad_banner")
        self.assertIsNone(result["smtp_code"])

    def test_probe_connect_error(self):
        class DeadSocket(FakeSmtpSocket):
            def connect(self, _addr):
                raise OSError("connection refused")

        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: DeadSocket([]))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertTrue(result["error"].startswith("connect_error"))

    def test_random_probe_local_format(self):
        local = ev.random_probe_local()
        self.assertTrue(local.startswith("evprobe-"))
        self.assertEqual(len(local), len("evprobe-") + 16)


# ------------------------------------------------------------------
# Verifier verdict mapping
# ------------------------------------------------------------------
class TestVerifier(unittest.TestCase):
    def test_valid_address(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Valid")
        self.assertEqual(result["smtp_code"], 250)
        self.assertEqual(result["mx_host"], "mail.example.com")
        self.assertEqual(result["reason_code"], "smtp_250")
        self.assertIn("duration_ms", result)
        self.assertTrue(result["checked_at"])

    def test_invalid_syntax(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("not-an-email")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertTrue(result["reason_code"].startswith("syntax_"))

    def test_no_mx_is_invalid(self):
        verifier, _dns, _probe = make_verifier(mx={})
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertEqual(result["reason_code"], "no_mx")

    def test_disposable(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("user@mailinator.com")
        self.assertEqual(result["verdict"], "Disposable")
        self.assertEqual(result["reason_code"], "disposable_domain")

    def test_role_account(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("support@example.com")
        self.assertEqual(result["verdict"], "Role")
        self.assertEqual(result["reason_code"], "role_account")

    def test_free_provider(self):
        verifier, _dns, _probe = make_verifier(
            mx={"gmail.com": (["mx.gmail.com"], False)})
        result = verifier.verify("sara@gmail.com")
        self.assertEqual(result["verdict"], "Free")

    def test_catchall_is_risky(self):
        verifier, _dns, probe = make_verifier(catchall_code=250)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Risky")
        self.assertEqual(result["reason_code"], "catch_all")
        self.assertTrue(any(addr.startswith("evprobe-") for addr in probe.calls))

    def test_catchall_probe_cached_per_domain(self):
        verifier, _dns, probe = make_verifier(catchall_code=250)
        verifier.verify("a@example.com")
        verifier.verify("b@example.com")
        random_calls = [c for c in probe.calls if c.startswith("evprobe-")]
        self.assertEqual(len(random_calls), 1, "catch-all probe must run once per domain")

    def test_catchall_disabled(self):
        verifier, _dns, probe = make_verifier(catchall_code=250,
                                              catch_all_probe=False)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Valid")
        self.assertFalse(any(c.startswith("evprobe-") for c in probe.calls))

    def test_smtp_550_invalid(self):
        verifier, _dns, _probe = make_verifier(main_code=550)
        result = verifier.verify("ghost@example.com")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertEqual(result["reason_code"], "smtp_550")

    def test_smtp_450_risky_greylist(self):
        verifier, _dns, _probe = make_verifier(main_code=450)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Risky")
        self.assertEqual(result["reason_code"], "smtp_greylist")

    def test_smtp_timeout_unknown(self):
        class TimeoutProbe:
            def probe(self, _email, _sender):
                return {"smtp_code": None, "banner": "", "accepted": None,
                        "error": "timeout", "transcript": []}

        verifier = ev.Verifier(settings={}, dns_client=FakeDns(),
                               probe_factory=lambda _h: TimeoutProbe())
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_timeout")

    def test_smtp_unreachable_unknown(self):
        class DeadProbe:
            def probe(self, _email, _sender):
                return {"smtp_code": None, "banner": "", "accepted": None,
                        "error": "connect_error: refused", "transcript": []}

        verifier = ev.Verifier(settings={}, dns_client=FakeDns(),
                               probe_factory=lambda _h: DeadProbe())
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_unreachable")

    def test_dns_timeout_unknown(self):
        class TimeoutDns(FakeDns):
            def get_mx(self, _domain):
                raise socket.timeout("timed out")

        verifier = ev.Verifier(settings={}, dns_client=TimeoutDns(),
                               probe_factory=lambda _h: FakeProbe())
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "dns_timeout")

    def test_mx_cache_avoids_repeat_dns(self):
        verifier, dns, _probe = make_verifier()
        verifier.verify("a@example.com")
        verifier.verify("b@example.com")
        self.assertEqual(dns.mx_calls.count("example.com"), 1)

    def test_spf_dmarc_checks_recorded(self):
        verifier, _dns, _probe = make_verifier(
            txt={"example.com": ["v=spf1 -all"]},
            dmarc_txt={"_dmarc.example.com": ["v=DMARC1; p=none"]})
        result = verifier.verify("sara@example.com")
        self.assertTrue(result["checks"]["spf"])
        self.assertTrue(result["checks"]["dmarc"])

    def test_verdict_counts(self):
        results = [{"verdict": "Valid"}, {"verdict": "Valid"},
                   {"verdict": "Unknown"}, {"verdict": "Bogus"}]
        counts = ev.verdict_counts(results)
        self.assertEqual(counts["Valid"], 2)
        self.assertEqual(counts["Unknown"], 1)
        self.assertEqual(counts["Bogus"], 1)


# ------------------------------------------------------------------
# Bulk engine
# ------------------------------------------------------------------
class TestBulkVerifier(unittest.TestCase):
    def _run(self, emails, **kwargs):
        verifier, _dns, _probe = make_verifier()
        seen = []
        done = []
        job = ev.BulkVerifier(verifier, emails, on_result=seen.append,
                              on_progress=lambda d, t: done.append((d, t)),
                              concurrency=kwargs.get("concurrency", 3),
                              courtesy_delay=0)
        job.start()
        import time as _time
        deadline = _time.time() + 10
        while job.running and _time.time() < deadline:
            _time.sleep(0.05)
        return job, seen, done

    def test_bulk_all_verified(self):
        job, seen, _done = self._run(["a@example.com", "b@example.com"])
        self.assertEqual(job.done, 2)
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(r["verdict"] == "Valid" for r in seen))

    def test_bulk_dedupes(self):
        job, seen, _done = self._run(["a@example.com", "A@EXAMPLE.COM",
                                      "b@example.com"])
        self.assertEqual(job.total, 2)
        self.assertEqual(job.duplicates, 1)

    def test_bulk_stop(self):
        verifier, _dns, _probe = make_verifier()
        job = ev.BulkVerifier(verifier,
                              [f"a{i}@example.com" for i in range(50)],
                              concurrency=1, courtesy_delay=0)
        job.start()
        job.stop()
        import time as _time
        deadline = _time.time() + 10
        while job.running and _time.time() < deadline:
            _time.sleep(0.05)
        self.assertFalse(job.running)

    def test_bulk_pause_resume(self):
        verifier, _dns, _probe = make_verifier()
        job = ev.BulkVerifier(verifier, ["a@example.com", "b@example.com"],
                              concurrency=1, courtesy_delay=0)
        job.pause()
        job.start()
        import time as _time
        _time.sleep(0.3)
        self.assertEqual(job.done, 0, "paused job must not verify")
        job.resume()
        deadline = _time.time() + 10
        while job.running and _time.time() < deadline:
            _time.sleep(0.05)
        self.assertEqual(job.done, 2)

    def test_bulk_concurrency_clamped(self):
        verifier, _dns, _probe = make_verifier()
        job = ev.BulkVerifier(verifier, ["a@example.com"], concurrency=99)
        self.assertEqual(job.concurrency, 10)
        job2 = ev.BulkVerifier(verifier, ["a@example.com"], concurrency=0)
        self.assertEqual(job2.concurrency, 1)


# ------------------------------------------------------------------
# Store
# ------------------------------------------------------------------
class TestStore(TempStoreCase):
    def test_save_load_roundtrip(self):
        store = ev.Store()
        store.data["lists"] = [ev.new_list("Friends", ["a@example.com"])]
        store.save()
        store2 = ev.Store()
        self.assertEqual(len(store2.data["lists"]), 1)
        self.assertEqual(store2.data["lists"][0]["emails"], ["a@example.com"])

    def test_default_settings_present(self):
        store = ev.Store()
        self.assertEqual(store.data["settings"]["concurrency"], 3)
        self.assertEqual(store.data["schema_version"], 1)

    def test_unknown_settings_keys_ignored(self):
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1,
                       "settings": {"concurrency": 5, "bogus_key": 1},
                       "lists": [], "results": []}, fh)
        store = ev.Store()
        self.assertEqual(store.data["settings"]["concurrency"], 5)
        self.assertNotIn("bogus_key", store.data["settings"])

    def test_corrupt_file_starts_fresh_with_warning(self):
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        store = ev.Store()
        self.assertEqual(store.data["lists"], [])
        self.assertTrue(store.load_warning)

    def test_corrupt_file_restores_from_bak(self):
        store = ev.Store()
        store.data["lists"] = [ev.new_list("Kept", ["a@example.com"])]
        store.save()  # writes .bak on the next save
        store.save()
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            fh.write("{corrupt")
        store2 = ev.Store()
        self.assertEqual(len(store2.data["lists"]), 1)
        self.assertIn(".bak", store2.load_warning)

    def test_backup_keeps_seven(self):
        store = ev.Store()
        store.save()
        for _ in range(9):
            store.backup()
        backups = [f for f in os.listdir(os.path.join(self.tmp.name, "backups"))
                   if f.startswith("emailverifier-backup-")]
        self.assertEqual(len(backups), 7)

    def test_new_list_dedupes(self):
        lst = ev.new_list("Test", ["a@x.com", "A@X.com", "b@x.com"])
        self.assertEqual(lst["emails"], ["a@x.com", "b@x.com"])
        self.assertEqual(lst["duplicates_removed"], 1)
        self.assertTrue(lst["id"])
        self.assertEqual(lst["name"], "Test")

    def test_restore_keeps_safety_copy(self):
        store = ev.Store()
        store.data["lists"] = [ev.new_list("Original", ["a@example.com"])]
        store.save()
        backup = store.backup()
        store.data["lists"] = []
        store.save()
        safety = store.restore(backup)
        self.assertTrue(os.path.exists(safety))
        self.assertEqual(len(store.data["lists"]), 1)


class TestThemes(unittest.TestCase):
    def test_both_palettes_present(self):
        for name in ("Light", "Dark"):
            self.assertIn(name, ev.THEMES)
            pal = ev.THEMES[name]
            for key in ("bg", "surface", "text", "muted", "border",
                        "accent", "on_accent", "input_bg", "tree_bg"):
                self.assertIn(key, pal, f"{name} missing {key}")

    def test_verdicts_covered(self):
        self.assertEqual(set(ev.VERDICTS),
                         {"Valid", "Invalid", "Risky", "Disposable",
                          "Unknown", "Role", "Free"})
        for verdict in ev.VERDICTS:
            self.assertIn(verdict, ev.VERDICT_COLOURS)

    def test_version_and_schema(self):
        self.assertEqual(ev.APP_VERSION, "2.0.0")
        self.assertEqual(ev.SCHEMA_VERSION, 1)
        self.assertEqual(ev.APP_OWNER, "Tetra Technology")


# ------------------------------------------------------------------
# v1.1 regression tests (one per audit finding, at least)
# ------------------------------------------------------------------
class StatefulSmtpSocket:
    """TCP socket fake with a single shared reader, so a STARTTLS
    wrap (which re-opens the reader) does not replay the script."""

    def __init__(self, script):
        self._buf = io.BytesIO(("\r\n".join(script) + "\r\n").encode("ascii"))
        self.sent = []
        self.connected_to = None

    def settimeout(self, _timeout):
        pass

    def connect(self, addr):
        self.connected_to = addr

    def sendall(self, data):
        self.sent.append(data.decode("ascii", "replace").strip())

    def makefile(self, _mode):
        return self._buf

    def close(self):
        pass


class FakeSslContext:
    def __init__(self):
        self.wrapped = []

    def wrap_socket(self, sock, server_hostname=None):
        self.wrapped.append(sock)
        return sock


class FailingSslContext:
    def wrap_socket(self, sock, server_hostname=None):
        raise RuntimeError("certificate verify failed")


class FakeTcpSocket:
    """TCP socket fake: replies with a canned DNS response,
    length-prefixed, in recv-sized chunks."""

    def __init__(self, response_for):
        self.response_for = response_for
        self._buf = b""
        self.sent = b""

    def settimeout(self, _timeout):
        pass

    def connect(self, _addr):
        pass

    def sendall(self, data):
        self.sent = data
        packet = data[2:]
        txid = struct.unpack(">H", packet[:2])[0]
        offset = 12
        labels = []
        while packet[offset] != 0:
            ln = packet[offset]
            offset += 1
            labels.append(packet[offset:offset + ln].decode("ascii"))
            offset += ln
        offset += 1
        qtype = struct.unpack(">H", packet[offset:offset + 2])[0]
        response = self.response_for(txid, ".".join(labels), qtype)
        self._buf = struct.pack(">H", len(response)) + response

    def recv(self, count):
        chunk, self._buf = self._buf[:count], self._buf[count:]
        return chunk

    def close(self):
        pass


class TestClassifyV11(unittest.TestCase):
    def test_530_unknown_starttls(self):
        verdict, code, _r = ev.classify_smtp_code(530)
        self.assertEqual(verdict, "Unknown")
        self.assertEqual(code, "smtp_starttls_required")

    def test_552_risky_mailbox_full(self):
        verdict, code, _r = ev.classify_smtp_code(552)
        self.assertEqual(verdict, "Risky")
        self.assertEqual(code, "smtp_mailbox_full")

    def test_554_risky(self):
        verdict, code, _r = ev.classify_smtp_code(554)
        self.assertEqual(verdict, "Risky")
        self.assertEqual(code, "smtp_554")

    def test_500_501_503_unknown(self):
        for code in (500, 501, 503):
            verdict, rcode, _r = ev.classify_smtp_code(code)
            self.assertEqual(verdict, "Unknown", code)
            self.assertEqual(rcode, f"smtp_{code}", code)

    def test_other_5xx_unknown_not_invalid(self):
        verdict, code, _r = ev.classify_smtp_code(599)
        self.assertEqual(verdict, "Unknown")
        self.assertEqual(code, "smtp_5xx")

    def test_550_551_553_still_invalid(self):
        for code in (550, 551, 553):
            self.assertEqual(ev.classify_smtp_code(code)[0], "Invalid", code)


class TestBareReply(unittest.TestCase):
    def test_bare_220_and_250_do_not_crash(self):
        script = ["220", "250", "250 OK", "250 OK"]
        probe = ev.SmtpProbe("mx.example.com",
                             socket_factory=lambda: FakeSmtpSocket(script))
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertEqual(result["smtp_code"], 250)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["error"], "")

    def test_parse_bare_code(self):
        self.assertEqual(ev.parse_smtp_reply("250"), (250, ""))
        self.assertEqual(ev.parse_smtp_reply("220"), (220, ""))


class TestSyntaxV11(unittest.TestCase):
    def test_trailing_dot_fqdn_valid(self):
        self.assertTrue(ev.validate_syntax("sara@example.com.")[0])

    def test_double_trailing_dot_invalid(self):
        ok, code, _r = ev.validate_syntax("sara@example.com..")
        self.assertFalse(ok)
        self.assertEqual(code, "domain_dot")

    def test_quoted_local_rejected_with_own_code(self):
        ok, code, reason = ev.validate_syntax('"john doe"@example.com')
        self.assertFalse(ok)
        self.assertEqual(code, "local_quoted")
        self.assertIn("not supported", reason)


class TestCsvSafeV11(unittest.TestCase):
    def test_leading_newline_formula_quoted(self):
        for dangerous in ("\n=cmd", "\v=cmd", "\f=cmd", "\u200b=cmd"):
            self.assertTrue(ev.csv_safe(dangerous).startswith("'"), repr(dangerous))

    def test_leading_newline_plain_unchanged(self):
        self.assertEqual(ev.csv_safe("\nhello"), "\nhello")
        self.assertEqual(ev.csv_safe("hello"), "hello")


class TestImportDetailed(unittest.TestCase):
    def test_semicolon_delimited(self):
        text = "name;email\nSara;sara@example.com\nAhmed;ahmed@example.com\n"
        emails, summary = ev.parse_import_detailed(text)
        self.assertEqual(emails, ["sara@example.com", "ahmed@example.com"])
        self.assertEqual(summary["delimiter"], ";")
        self.assertTrue(summary["header_recognised"])

    def test_e_mail_address_header(self):
        text = "Name,E-mail Address\nSara,sara@example.com\n"
        emails, summary = ev.parse_import_detailed(text)
        self.assertEqual(emails, ["sara@example.com"])
        self.assertTrue(summary["header_recognised"])

    def test_tab_delimited(self):
        text = "name\temail\nSara\tsara@example.com\n"
        emails, summary = ev.parse_import_detailed(text)
        self.assertEqual(emails, ["sara@example.com"])
        self.assertEqual(summary["delimiter"], "\t")

    def test_invalid_rows_reported_not_dropped(self):
        text = "email\nsara@example.com\nnot-an-email\nahmed@example.com\n"
        emails, summary = ev.parse_import_detailed(text)
        self.assertEqual(emails, ["sara@example.com", "not-an-email",
                                  "ahmed@example.com"])
        self.assertEqual(summary["invalid_rows"], [(3, "not-an-email")])

    def test_sample_file_still_imports_nine(self):
        with open(os.path.join(ROOT, "sample-emails.csv"),
                  encoding="utf-8") as fh:
            text = fh.read()
        emails, summary = ev.parse_import_detailed(text)
        self.assertEqual(len(emails), 9)
        self.assertEqual(len(summary["invalid_rows"]), 1)


class TestDnsV11(unittest.TestCase):
    def test_aaaa_canonical_compressed(self):
        rdata = bytes.fromhex("20010db8000000000000000000000001")
        response = make_dns_response(7, "example.com", ev.DNS_TYPE_AAAA,
                                     [(ev.DNS_TYPE_AAAA, rdata)])
        self.assertEqual(ev.parse_dns_response(response, ev.DNS_TYPE_AAAA),
                         [("2001:db8::1",)])

    def test_tc_bit_raises_truncated(self):
        response = bytearray(make_dns_response(
            7, "example.com", ev.DNS_TYPE_MX, []))
        response[2:4] = struct.pack(">H", 0x8380)  # TC bit set
        with self.assertRaises(ValueError) as ctx:
            ev.parse_dns_response(bytes(response), ev.DNS_TYPE_MX)
        self.assertIn("truncated", str(ctx.exception))

    def test_tc_reply_retried_over_tcp(self):
        def udp_responder(txid, qname, qtype):
            response = bytearray(make_dns_response(txid, qname, qtype, []))
            response[2:4] = struct.pack(">H", 0x8380)
            return bytes(response)

        def tcp_responder(txid, qname, qtype):
            return make_dns_response(
                txid, qname, qtype,
                [(ev.DNS_TYPE_MX, mx_rdata(10, "mail.example.com"))])

        client = ev.DnsClient(
            socket_factory=lambda: FakeUdpSocket(udp_responder),
            tcp_socket_factory=lambda: FakeTcpSocket(tcp_responder))
        hosts, fallback = client.get_mx("example.com")
        self.assertEqual(hosts, ["mail.example.com"])
        self.assertFalse(fallback)

    def test_null_mx_no_a_fallback(self):
        seen_qtypes = []

        def responder(txid, qname, qtype):
            seen_qtypes.append(qtype)
            if qtype == ev.DNS_TYPE_MX:
                return make_dns_response(
                    txid, qname, qtype,
                    [(ev.DNS_TYPE_MX, mx_rdata(0, "."))])
            return make_dns_response(
                txid, qname, qtype,
                [(ev.DNS_TYPE_A, bytes([93, 184, 216, 34]))])

        client = ev.DnsClient(socket_factory=lambda: FakeUdpSocket(responder))
        hosts, fallback, null_mx = client.get_mx_info("example.com")
        self.assertEqual(hosts, [])
        self.assertTrue(null_mx)
        self.assertEqual(seen_qtypes, [ev.DNS_TYPE_MX],
                         "null MX must not fall back to A/AAAA")


class TestSmtpStarttls(unittest.TestCase):
    # Correct RFC 3207 sequence: banner, EHLO (2 lines), STARTTLS,
    # 220, then a SECOND EHLO on the TLS connection (H1), MAIL
    # FROM, RCPT TO, QUIT. The v1.1 script omitted the second
    # EHLO and its reply, which is exactly why H1 was invisible.
    SCRIPT = ["220 mx.example.com ESMTP", "250-mx.example.com",
              "250 STARTTLS", "220 Go ahead", "250 mx.example.com Hello",
              "250 OK", "250 OK", "221 Bye"]

    def test_starttls_negotiated_when_advertised(self):
        holder = {}
        ctx = FakeSslContext()
        probe = ev.SmtpProbe(
            "mx.example.com",
            socket_factory=lambda: holder.setdefault("sock", StatefulSmtpSocket(self.SCRIPT)),
            use_starttls=True, ssl_context=ctx)
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertTrue(result["accepted"])
        self.assertTrue(result["tls"])
        self.assertEqual(len(ctx.wrapped), 1)
        self.assertIn("STARTTLS", holder["sock"].sent)

    def test_starttls_off_never_sent(self):
        holder = {}
        probe = ev.SmtpProbe(
            "mx.example.com",
            socket_factory=lambda: holder.setdefault("sock", StatefulSmtpSocket(self.SCRIPT)),
            use_starttls=False)
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertTrue(result["accepted"])
        self.assertFalse(result["tls"])
        self.assertNotIn("STARTTLS", holder["sock"].sent)

    def test_starttls_wrap_failure_falls_back_plain(self):
        holder = {}
        probe = ev.SmtpProbe(
            "mx.example.com",
            socket_factory=lambda: holder.setdefault("sock", StatefulSmtpSocket(self.SCRIPT)),
            use_starttls=True, ssl_context=FailingSslContext())
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertTrue(result["accepted"])
        self.assertFalse(result["tls"], "TLS must not be claimed when the wrap failed")


class TestVerifierV11(unittest.TestCase):
    def test_role_flag_preserved_on_550(self):
        verifier, _dns, _probe = make_verifier(main_code=550)
        result = verifier.verify("support@example.com")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertEqual(result["reason_code"], "smtp_550")
        self.assertIn("role", result["reason"])

    def test_free_flag_preserved_on_550(self):
        verifier, _dns, _probe = make_verifier(
            main_code=550, mx={"gmail.com": (["mx.gmail.com"], False)})
        result = verifier.verify("sara@gmail.com")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertIn("free", result["reason"])

    def test_catchall_greylisted_is_uncertain_not_valid(self):
        verifier, _dns, _probe = make_verifier(main_code=250, catchall_code=450)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Risky")
        self.assertEqual(result["reason_code"], "catch_all_uncertain")

    def test_catchall_rejected_is_not_catchall(self):
        verifier, _dns, _probe = make_verifier(main_code=250, catchall_code=550)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Valid")

    def test_null_mx_is_invalid(self):
        verifier, _dns, _probe = make_verifier(null_mx={"example.com"})
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertEqual(result["reason_code"], "no_mx_null")

    def test_552_risky_mailbox_full(self):
        verifier, _dns, _probe = make_verifier(main_code=552)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Risky")
        self.assertEqual(result["reason_code"], "smtp_mailbox_full")

    def test_530_unknown_starttls(self):
        verifier, _dns, _probe = make_verifier(main_code=530)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_starttls_required")

    def test_554_and_500_unknown(self):
        verifier, _dns, _probe = make_verifier(main_code=554)
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Risky")
        self.assertEqual(result["reason_code"], "smtp_554")
        for code, rcode in ((500, "smtp_500"),
                            (501, "smtp_501"), (503, "smtp_503")):
            verifier, _dns, _probe = make_verifier(main_code=code)
            result = verifier.verify("sara@example.com")
            self.assertEqual(result["verdict"], "Unknown", code)
            self.assertEqual(result["reason_code"], rcode, code)

    def test_mail_from_rejected_is_unknown(self):
        class SenderRejectedProbe:
            def probe(self, _email, _sender):
                return {"smtp_code": 530, "banner": "220 fake",
                        "accepted": None, "error": "mail_from_rejected",
                        "transcript": []}

        verifier = ev.Verifier(settings={}, dns_client=FakeDns(),
                               probe_factory=lambda _h: SenderRejectedProbe())
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "smtp_mail_from_rejected")
        self.assertEqual(result["smtp_code"], 530)

    def test_result_carries_tls_flag(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("sara@example.com")
        self.assertIn("tls", result)
        self.assertFalse(result["tls"])

    def test_trailing_dot_verified(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("sara@example.com.")
        self.assertEqual(result["verdict"], "Valid")
        self.assertEqual(result["email"], "sara@example.com")


class TestSettingsValidation(TempStoreCase):
    def test_wrong_typed_settings_reset_to_defaults(self):
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1,
                       "settings": {"concurrency": "three",
                                    "smtp_timeout": "ten",
                                    "smtp_port": 99999,
                                    "theme": "Bogus",
                                    "use_starttls": "yes",
                                    "courtesy_delay": "1.5",
                                    "data_file": "/tmp/nowhere.json"},
                       "lists": [], "results": []}, fh)
        store = ev.Store()
        self.assertEqual(store.data["settings"]["concurrency"], 3)
        self.assertEqual(store.data["settings"]["smtp_timeout"], 10)
        self.assertEqual(store.data["settings"]["smtp_port"], 65535)
        self.assertEqual(store.data["settings"]["theme"], "Light")
        self.assertFalse(store.data["settings"]["use_starttls"])
        self.assertEqual(store.data["settings"]["courtesy_delay"], 1.5)
        self.assertNotIn("data_file", store.data["settings"])
        self.assertTrue(store.load_warning)

    def test_non_dict_results_dropped(self):
        good = {"email": "a@example.com", "verdict": "Valid",
                "reason_code": "smtp_250", "reason": "ok",
                "smtp_code": 250, "mx_host": "mx.example.com",
                "duration_ms": 5, "checked_at": "2026-12-15 04:00:00",
                "checks": {}}
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "settings": {},
                       "lists": [], "results": ["not-a-dict", 42, good]}, fh)
        store = ev.Store()
        self.assertEqual(store.data["results"], [good])
        self.assertIn("dropped", store.load_warning)

    def test_dead_settings_dropped_on_load(self):
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "settings": {},
                       "lists": [], "results": [],
                       "onboarding": {"seen_first_run": False}}, fh)
        store = ev.Store()
        self.assertNotIn("onboarding", store.data)
        self.assertNotIn("data_file", store.data["settings"])

    def test_new_list_has_verification_fields(self):
        lst = ev.new_list("Test", ["a@x.com"])
        self.assertEqual(lst["last_verified"], "")
        self.assertEqual(lst["last_counts"], {})

    def test_csv_rows_include_tls(self):
        results = [{"email": "a@example.com", "verdict": "Valid",
                    "reason_code": "smtp_250", "reason": "ok",
                    "smtp_code": 250, "tls": True, "mx_host": "mx.example.com",
                    "duration_ms": 5, "checked_at": "2026-12-15 04:00:00"}]
        header, rows = ev.results_to_csv_rows(results)
        self.assertIn("tls", header)
        self.assertEqual(rows[0][header.index("tls")], "yes")


class TestRestoreValidation(TempStoreCase):
    def test_corrupt_restore_refused_data_kept(self):
        store = ev.Store()
        store.data["lists"] = [ev.new_list("Original", ["a@example.com"])]
        store.save()
        bad = os.path.join(self.tmp.name, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("{corrupt")
        with self.assertRaises(ValueError):
            store.restore(bad)
        self.assertEqual(len(store.data["lists"]), 1)
        self.assertEqual(store.data["lists"][0]["name"], "Original")

    def test_wrong_shape_restore_refused(self):
        store = ev.Store()
        store.data["lists"] = [ev.new_list("Original", ["a@example.com"])]
        store.save()
        bad = os.path.join(self.tmp.name, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump(["not", "a", "dict"], fh)
        with self.assertRaises(ValueError):
            store.restore(bad)
        self.assertEqual(len(store.data["lists"]), 1)


class TestBulkPacing(unittest.TestCase):
    def test_same_domain_probes_serialised(self):
        import threading as _threading
        import time as _time

        class RecordingVerifier:
            def __init__(self):
                self.lock = _threading.Lock()
                self.current = 0
                self.max_current = 0

            def verify(self, email):
                with self.lock:
                    self.current += 1
                    self.max_current = max(self.max_current, self.current)
                _time.sleep(0.05)
                with self.lock:
                    self.current -= 1
                return {"email": email, "verdict": "Valid",
                        "reason_code": "smtp_250", "reason": "ok",
                        "smtp_code": 250, "mx_host": "mx.example.com",
                        "duration_ms": 50, "checks": {},
                        "checked_at": "2026-12-15 04:00:00"}

        recorder = RecordingVerifier()
        job = ev.BulkVerifier(recorder,
                              ["a@example.com", "b@example.com", "c@example.com"],
                              concurrency=3, courtesy_delay=0)
        job.start()
        deadline = _time.time() + 10
        while job.running and _time.time() < deadline:
            _time.sleep(0.05)
        self.assertEqual(job.done, 3)
        self.assertEqual(recorder.max_current, 1,
                         "same-domain probes must not run concurrently")

    def test_catchall_once_under_concurrency(self):
        verifier, _dns, probe = make_verifier(catchall_code=250)
        job = ev.BulkVerifier(verifier,
                              ["a@example.com", "b@example.com", "c@example.com"],
                              concurrency=3, courtesy_delay=0)
        job.start()
        import time as _time
        deadline = _time.time() + 10
        while job.running and _time.time() < deadline:
            _time.sleep(0.05)
        random_calls = [c for c in probe.calls if c.startswith("evprobe-")]
        self.assertEqual(len(random_calls), 1,
                         "catch-all probe must run once per domain even under concurrency")


# v1.2 reproduction tests (one per audit finding; written
# BEFORE the fix, each must fail on v1.1.0 and pass after)
# ------------------------------------------------------------------
def cname_rdata(target):
    wire = b""
    for label in target.rstrip(".").split("."):
        encoded = label.encode("ascii")
        wire += struct.pack("B", len(encoded)) + encoded
    wire += b"\x00"
    return wire


class StatefulStarttlsSocket:
    """Command-driven SMTP fake: 503s MAIL FROM until a second
    EHLO is seen after STARTTLS (RFC 3207)."""

    def __init__(self, fail_post_tls_ehlo=False):
        self.sent = []
        self._replies = ["220 mx.example.com ready"]
        self._tls_done = False
        self._ehlo_after_tls = False
        self.fail_post_tls_ehlo = fail_post_tls_ehlo
        self.connected_to = None

    def settimeout(self, _timeout):
        pass

    def connect(self, addr):
        self.connected_to = addr

    def sendall(self, data):
        cmd = data.decode("ascii", "replace").strip()
        self.sent.append(cmd)
        upper = cmd.upper()
        if upper.startswith("EHLO") or upper.startswith("HELO"):
            if self._tls_done:
                self._ehlo_after_tls = True
                if self.fail_post_tls_ehlo:
                    self._replies.append("500 EHLO failed")
                    return
            self._replies.append("250-mx.example.com Hello")
            self._replies.append("250 STARTTLS")
        elif upper == "STARTTLS":
            self._replies.append("220 Go ahead")
            self._tls_done = True
        elif upper.startswith("MAIL FROM"):
            if self._tls_done and not self._ehlo_after_tls:
                self._replies.append("503 Bad sequence of commands")
            else:
                self._replies.append("250 OK")
        elif upper.startswith("RCPT TO"):
            self._replies.append("250 OK")
        elif upper == "QUIT":
            self._replies.append("221 Bye")

    def makefile(self, _mode):
        return _StatefulStarttlsReader(self)

    def close(self):
        pass


class _StatefulStarttlsReader:
    def __init__(self, sock):
        self.sock = sock

    def readline(self):
        if self.sock._replies:
            return (self.sock._replies.pop(0) + "\r\n").encode("ascii")
        return b""


class TimeoutUdpSocket:
    def settimeout(self, _timeout):
        pass

    def sendto(self, packet, _addr):
        return len(packet)

    def recvfrom(self, _size):
        raise socket.timeout("timed out")

    def close(self):
        pass


class RecordingUdpSocket:
    def __init__(self):
        self.sent = []

    def settimeout(self, _timeout):
        pass

    def sendto(self, packet, _addr):
        self.sent.append(packet)
        return len(packet)

    def recvfrom(self, _size):
        raise socket.timeout("timed out")

    def close(self):
        pass


class DotTolerantDns(FakeDns):
    """Like a real DNS resolver: a trailing dot on the domain
    does not stop the lookup."""

    def get_mx_info(self, domain):
        return super().get_mx_info(domain.rstrip("."))


class RaisingTxtDns(FakeDns):
    def get_txt(self, domain):
        raise socket.timeout("timed out")


class TestStarttlsPostEhloV12(unittest.TestCase):
    def test_post_tls_ehlo_is_sent_before_mail_from(self):
        holder = {}
        probe = ev.SmtpProbe(
            "mx.example.com", port=587, use_starttls=True,
            socket_factory=lambda: holder.setdefault(
                "sock", StatefulStarttlsSocket()),
            ssl_context=FakeSslContext())
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertTrue(result["accepted"], result)
        self.assertTrue(result["tls"])
        sent = holder["sock"].sent
        ehlo_count = sum(1 for c in sent
                         if c.upper().startswith(("EHLO", "HELO")))
        self.assertEqual(ehlo_count, 2,
                         f"expected EHLO before and after STARTTLS, sent={sent}")
        self.assertLess(sent.index("STARTTLS"),
                        [i for i, c in enumerate(sent)
                         if c.upper().startswith(("EHLO", "HELO"))][1])

    def test_post_tls_ehlo_failure_is_honest_not_tls_failure(self):
        holder = {}
        probe = ev.SmtpProbe(
            "mx.example.com", port=587, use_starttls=True,
            socket_factory=lambda: holder.setdefault(
                "sock", StatefulStarttlsSocket(fail_post_tls_ehlo=True)),
            ssl_context=FakeSslContext())
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertFalse(result["accepted"])
        self.assertEqual(result["error"], "ehlo_failed")
        self.assertTrue(result["tls"],
                        "TLS was negotiated; only the post-TLS EHLO failed")


class TestTxtFailureAndCacheV12(unittest.TestCase):
    def test_txt_timeout_returns_none_not_empty(self):
        client = ev.DnsClient(socket_factory=TimeoutUdpSocket, retries=0)
        self.assertIsNone(client.get_txt("example.com"))

    def test_txt_timeout_verifier_reports_not_checked(self):
        verifier = ev.Verifier(dns_client=RaisingTxtDns(),
                                probe_factory=lambda _h: FakeProbe())
        result = verifier.verify("sara@example.com")
        self.assertIsNone(result["checks"].get("spf"))
        self.assertIsNone(result["checks"].get("dmarc"))

    def test_txt_lookups_cached_per_domain(self):
        fake_dns = FakeDns(txt={"example.com": ["v=spf1 -all"]},
                           dmarc_txt={"_dmarc.example.com": ["v=DMARC1; p=none"]})
        verifier = ev.Verifier(dns_client=fake_dns,
                                probe_factory=lambda _h: FakeProbe())
        verifier.verify("a@example.com")
        verifier.verify("b@example.com")
        self.assertEqual(len(fake_dns.txt_calls), 2,
                         f"TXT must be looked up once per domain, got {fake_dns.txt_calls}")


class TestDoubleDotV12(unittest.TestCase):
    def test_double_trailing_dot_invalid_end_to_end(self):
        verifier = ev.Verifier(dns_client=DotTolerantDns(),
                                probe_factory=lambda _h: FakeProbe())
        result = verifier.verify("sara@example.com..")
        self.assertEqual(result["verdict"], "Invalid")
        self.assertEqual(result["reason_code"], "syntax_domain_dot")

    def test_single_trailing_dot_still_valid(self):
        verifier = ev.Verifier(dns_client=DotTolerantDns(),
                                probe_factory=lambda _h: FakeProbe())
        result = verifier.verify("sara@example.com.")
        self.assertEqual(result["verdict"], "Valid")
        self.assertEqual(result["email"], "sara@example.com")


class TestImportColumnChoiceV12(unittest.TestCase):
    def test_headerless_email_in_second_column(self):
        emails, summary = ev.parse_import_detailed(
            "Sara,sara@example.com\nBob,bob@example.com\n")
        self.assertEqual(emails, ["sara@example.com", "bob@example.com"])
        self.assertEqual(summary.get("column"), 1)

    def test_headerless_email_in_first_column_still_works(self):
        emails, summary = ev.parse_import_detailed(
            "sara@example.com,Sara\nbob@example.com,Bob\n")
        self.assertEqual(emails, ["sara@example.com", "bob@example.com"])
        self.assertEqual(summary.get("column"), 0)

    def test_short_rows_counted_invalid(self):
        emails, summary = ev.parse_import_detailed(
            "Name,Email\nSara\nBob,bob@example.com\n")
        self.assertEqual(emails, ["bob@example.com"])
        self.assertEqual([row for row, _cell in summary["invalid_rows"]], [2])


class TestCnameV12(unittest.TestCase):
    def test_cname_followed_for_a_fallback(self):
        def responder(txid, qname, qtype):
            if qtype == ev.DNS_TYPE_MX:
                return make_dns_response(txid, qname, qtype, [])
            if qname == "example.com":
                return make_dns_response(
                    txid, qname, qtype,
                    [(5, cname_rdata("alias.example.net"))])
            return make_dns_response(
                txid, qname, qtype,
                [(ev.DNS_TYPE_A, bytes([93, 184, 216, 34]))])

        client = ev.DnsClient(socket_factory=lambda: FakeUdpSocket(responder))
        hosts, fallback, null_mx = client.get_mx_info("example.com")
        self.assertEqual(hosts, ["93.184.216.34"])
        self.assertTrue(fallback)
        self.assertFalse(null_mx)

    def test_cname_loop_is_bounded(self):
        def responder(txid, qname, qtype):
            if qtype == ev.DNS_TYPE_MX:
                return make_dns_response(txid, qname, qtype, [])
            return make_dns_response(
                txid, qname, qtype, [(5, cname_rdata(qname))])

        client = ev.DnsClient(socket_factory=lambda: FakeUdpSocket(responder))
        hosts, _fallback, _null = client.get_mx_info("example.com")
        self.assertEqual(hosts, [])

    def test_tcp_reply_wrong_txid_rejected(self):
        def responder(_txid, qname, qtype):
            return make_dns_response(
                9999, qname, qtype,
                [(ev.DNS_TYPE_MX, mx_rdata(10, "mail.example.com"))])

        client = ev.DnsClient(tcp_socket_factory=lambda: FakeTcpSocket(responder))
        with self.assertRaises(ValueError) as ctx:
            client.query_tcp("example.com", ev.DNS_TYPE_MX)
        self.assertIn("transaction id", str(ctx.exception))


class TestDnsTxidV12(unittest.TestCase):
    def test_fresh_txid_per_retry(self):
        sock = RecordingUdpSocket()
        client = ev.DnsClient(socket_factory=lambda: sock, retries=2)
        with self.assertRaises(socket.timeout):
            client.query("example.com", ev.DNS_TYPE_A)
        self.assertEqual(len(sock.sent), 3)
        txids = {packet[:2] for packet in sock.sent}
        self.assertEqual(len(txids), 3, "each retry must use a fresh txid")


class TestStoreShapeV12(TempStoreCase):
    def _write_data(self, payload):
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)

    def test_string_emails_dropped_not_split(self):
        self._write_data({"schema_version": 1, "settings": {},
                          "lists": [{"id": "l1", "name": "A", "emails": "abc"}],
                          "results": []})
        store = ev.Store()
        self.assertEqual(store.data["lists"][0]["emails"], [])
        self.assertIn("emails", store.load_warning)

    def test_duplicate_list_ids_regenerated(self):
        self._write_data({"schema_version": 1, "settings": {},
                          "lists": [{"id": "dup", "name": "A",
                                     "emails": ["a@example.com"]},
                                    {"id": "dup", "name": "B",
                                     "emails": ["b@example.com"]}],
                          "results": []})
        store = ev.Store()
        ids = [lst["id"] for lst in store.data["lists"]]
        self.assertEqual(len(set(ids)), 2, f"list ids must be unique: {ids}")
        self.assertEqual(
            [lst["name"] for lst in store.data["lists"]], ["A", "B"])

    def test_future_schema_restore_refused(self):
        store = ev.Store()
        store.data["lists"] = [ev.new_list("Original", ["a@example.com"])]
        store.save()
        bad = os.path.join(self.tmp.name, "future.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 99, "settings": {},
                       "lists": [], "results": []}, fh)
        with self.assertRaises(ValueError):
            store.restore(bad)
        self.assertEqual(len(store.data["lists"]), 1)

    def test_future_schema_payload_rejected(self):
        with self.assertRaises(ValueError):
            ev.validate_data_payload({"schema_version": 99, "settings": {},
                                      "lists": [], "results": []})

    def test_prune_keeps_newest_by_mtime(self):
        store = ev.Store()
        directory = store._backup_dir()
        os.makedirs(directory, exist_ok=True)
        base = 1_700_000_000
        # Eight backups; the suffixed same-stamp file is the OLDEST
        # by mtime even though it sorts late lexicographically.
        names = []
        for i in range(1, 8):
            name = f"emailverifier-backup-2026-12-15_12000{i}.json"
            names.append(name)
        names.append("emailverifier-backup-2026-12-15_120008-2.json")
        for i, name in enumerate(names):
            path = os.path.join(directory, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{}")
            # Oldest mtime on the suffixed file, newest on stamp 01.
            mtime = base + (100 if i == 7 else 200 + i)
            os.utime(path, (mtime, mtime))
        store._prune_backups()
        remaining = sorted(os.listdir(directory))
        self.assertEqual(len(remaining), 7)
        self.assertNotIn("emailverifier-backup-2026-12-15_120008-2.json",
                         remaining)
        self.assertIn("emailverifier-backup-2026-12-15_120001.json",
                      remaining)


class TestSyntaxPunycodeV12(unittest.TestCase):
    def test_punycode_tld_accepted(self):
        self.assertTrue(ev.validate_syntax("sara@example.xn--p1ai")[0])

    def test_numeric_tld_still_rejected(self):
        self.assertFalse(ev.validate_syntax("sara@example.123")[0])

    def test_normalise_email_used_by_verify(self):
        verifier, _dns, _probe = make_verifier()
        result = verifier.verify("Sara@Example.COM")
        self.assertEqual(result["email"], "Sara@example.com")
        self.assertEqual(result["verdict"], "Valid")


if __name__ == "__main__":
    unittest.main()
