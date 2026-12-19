"""EmailVerifier Pro v1.4 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v1.4-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v

The M2 finding (closing mid-single-verify loses the result) is a GUI
finding: its reproduction lives in tests/gui_smoke.py, following the
v1.3 M6 pattern, because it needs a real Tk window under xvfb.
"""
import importlib.util
import os
import socket
import struct
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_app():
    spec = importlib.util.spec_from_file_location(
        "emailverifier", os.path.join(ROOT, "emailverifier-pro.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load_app()


def make_dns_response(txid, qname, qtype, answers, flags=0x8180):
    """Build a minimal DNS response packet.

    answers: list of (rtype, rdata_bytes).
    """
    header = struct.pack(">HHHHHH", txid, flags, 1, len(answers), 0, 0)
    qname_wire = b""
    for label in qname.rstrip(".").split("."):
        encoded = label.encode("idna")
        qname_wire += struct.pack("B", len(encoded)) + encoded
    qname_wire += b"\x00"
    question = qname_wire + struct.pack(">HH", qtype, 1)
    body = b""
    for rtype, rdata in answers:
        body += qname_wire + struct.pack(">HHIH", rtype, 1, 60, len(rdata))
        body += rdata
    return header + question + body


def mx_rdata(pref, exchange):
    wire = b""
    for label in exchange.rstrip(".").split("."):
        encoded = label.encode("idna")
        wire += struct.pack("B", len(encoded)) + encoded
    wire += b"\x00"
    return struct.pack(">H", pref) + wire


def txt_rdata(text):
    raw = text.encode("utf-8")
    return struct.pack("B", len(raw)) + raw


class FakeUdpSocket:
    """UDP socket fake: replies with a canned DNS response."""

    def __init__(self, response_for):
        self.response_for = response_for  # fn(txid, qname, qtype) -> bytes
        self.sent = b""
        self.sent_addr = None

    def settimeout(self, _timeout):
        pass

    def sendto(self, packet, addr):
        self.sent = packet
        self.sent_addr = addr
        return len(packet)

    def recvfrom(self, _size):
        txid = struct.unpack(">H", self.sent[:2])[0]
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


# ------------------------------------------------------------------
# M1 -- a dotted-quad-shaped value that is not a valid IPv4 must
# not pass dns_server validation
# ------------------------------------------------------------------
class TestDottedQuadValidation(unittest.TestCase):
    BAD_QUADS = ["256.256.256.256", "8.8.8.888", "999.999.999.999",
                 "1.2.3.4.5", "1.2.3"]

    def test_all_numeric_dotted_values_are_refused(self):
        for value in self.BAD_QUADS:
            with self.subTest(value=value):
                self.assertFalse(
                    ev._is_valid_dns_server(value),
                    f"{value!r} looks like an IPv4 attempt but is not one")
                _coerced, valid, _clamped = ev.coerce_setting("dns_server", value)
                self.assertFalse(
                    valid,
                    f"coerce_setting must refuse {value!r} instead of "
                    "saving a server that then breaks every DNS lookup")

    def test_valid_servers_are_still_accepted(self):
        for value in ("8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "::1",
                      "dns.example.com", "ns1.example.com",
                      "dns-1.example.com", "123"):
            with self.subTest(value=value):
                self.assertTrue(ev._is_valid_dns_server(value),
                                f"{value!r} must still be accepted")
                coerced, valid, _clamped = ev.coerce_setting("dns_server", value)
                self.assertTrue(valid)
                self.assertEqual(coerced, value)

    def test_existing_refusals_are_unchanged(self):
        for value in ("not a host!!", "", "8.8.8.8:53", "example.com.",
                      "-bad.example.com", "a" * 64 + ".example.com"):
            with self.subTest(value=value):
                self.assertFalse(ev._is_valid_dns_server(value))


# ------------------------------------------------------------------
# L1 -- the DNS client must be cached per Verifier, not rebuilt
# on every lookup
# ------------------------------------------------------------------
class TestDnsClientCached(unittest.TestCase):
    def test_dns_client_is_the_same_object_across_lookups(self):
        verifier = ev.Verifier(settings={"dns_server": "dns.example.com"})
        self.assertIs(verifier._dns_client(), verifier._dns_client(),
                      "_dns_client() must return the cached client, not "
                      "build a new one on every call")

    def test_hostname_server_resolved_once_for_three_verifies(self):
        """A hostname DNS server must be resolved once per Verifier,
        not once per DNS lookup (9 getaddrinfo calls for 3 verifies
        on the v1.3 tree)."""
        calls = []

        real_getaddrinfo = socket.getaddrinfo

        def counting_getaddrinfo(*args, **kwargs):
            calls.append(args)
            return [(socket.AF_INET, socket.SOCK_DGRAM, 6, "",
                     ("8.8.8.8", 53))]

        def response_for(txid, qname, qtype):
            if qtype == 15:
                answers = [(15, mx_rdata(10, "mail.example.com"))]
            elif qtype == 16:
                text = ("v=DMARC1; p=none" if qname.startswith("_dmarc.")
                        else "v=spf1 -all")
                answers = [(16, txt_rdata(text))]
            else:
                answers = []
            return make_dns_response(txid, qname, qtype, answers)

        real_socket = socket.socket
        socket.getaddrinfo = counting_getaddrinfo
        socket.socket = lambda *a, **k: FakeUdpSocket(response_for)
        try:
            verifier = ev.Verifier(
                settings={"dns_server": "dns.example.com"},
                probe_factory=lambda _host: FakeProbe())
            for addr in ("a@example.com", "b@example.com", "c@example.com"):
                result = verifier.verify(addr)
                self.assertEqual(result["verdict"], "Valid")
        finally:
            socket.getaddrinfo = real_getaddrinfo
            socket.socket = real_socket
        self.assertEqual(len(calls), 1,
                         "a hostname DNS server must be resolved once "
                         f"per Verifier, not {len(calls)} times for 3 "
                         "verifies")


if __name__ == "__main__":
    unittest.main()
