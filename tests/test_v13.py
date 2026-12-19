"""EmailVerifier Pro v1.3 reproduction tests (stdlib unittest, no network, no GUI).

Each test reproduces one finding from
~/workspace/EmailVerifier-Pro-v1.3-Improvement-Audit.md with a failing
test BEFORE the fix. Run: python -m unittest discover -s tests -v
"""
import importlib.util
import io
import json
import os
import socket
import struct
import tempfile
import time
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
    body = header + question
    for rtype, rdata in answers:
        body += struct.pack(">HHHIH", 0xC00C, rtype, 1, 300, len(rdata)) + rdata
    return body


def mx_rdata(pref, exchange):
    wire = b""
    for label in exchange.rstrip(".").split("."):
        encoded = label.encode("ascii")
        wire += struct.pack("B", len(encoded)) + encoded
    wire += b"\x00"
    return struct.pack(">H", pref) + wire


def cname_rdata(target):
    wire = b""
    for label in target.rstrip(".").split("."):
        encoded = label.encode("ascii")
        wire += struct.pack("B", len(encoded)) + encoded
    wire += b"\x00"
    return wire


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
# M1 -- a transient TXT failure must not be cached for a whole bulk run
# ------------------------------------------------------------------
class FlakyTxtDns:
    """TXT lookup fails (timeout) the first two calls, then succeeds."""

    def __init__(self):
        self.txt_calls = []

    def get_mx_info(self, domain):
        return ["mail.example.com"], False, False

    def get_txt(self, domain):
        self.txt_calls.append(domain)
        if len(self.txt_calls) <= 2:
            raise socket.timeout("simulated transient TXT timeout")
        if domain.startswith("_dmarc."):
            return []
        return ["v=spf1 -all"]


class TestTxtFailureNotCached(unittest.TestCase):
    def test_transient_txt_failure_recovers_on_next_address(self):
        dns = FlakyTxtDns()
        probe = FakeProbe()
        verifier = ev.Verifier(settings={}, dns_client=dns,
                                probe_factory=lambda _host: probe)
        first = verifier.verify("a@example.com")
        self.assertIsNone(first["checks"]["spf"],
                          "first verify must report SPF not checked")
        second = verifier.verify("b@example.com")
        self.assertTrue(second["checks"]["spf"],
                        "a transient TXT failure must not poison later "
                        "addresses on the same domain")
        self.assertGreater(len(dns.txt_calls), 2,
                           "the failed TXT lookup must be retried, not "
                           "served from a cache of the failure")


# ------------------------------------------------------------------
# M2 -- a valid IPv6 DNS server must work; a bad one must be refused
# ------------------------------------------------------------------
class TestIpv6DnsServer(unittest.TestCase):
    def test_default_udp_socket_family_follows_server(self):
        client6 = ev.DnsClient(server="2001:4860:4860::8888")
        sock6 = client6._default_socket()
        try:
            self.assertEqual(sock6.family, socket.AF_INET6)
        finally:
            sock6.close()
        client4 = ev.DnsClient(server="8.8.8.8")
        sock4 = client4._default_socket()
        try:
            self.assertEqual(sock4.family, socket.AF_INET)
        finally:
            sock4.close()

    def test_default_tcp_socket_family_follows_server(self):
        client6 = ev.DnsClient(server="2001:4860:4860::8888")
        sock6 = client6._default_tcp_socket()
        try:
            self.assertEqual(sock6.family, socket.AF_INET6)
        finally:
            sock6.close()

    def test_ipv6_query_reaches_ipv6_server(self):
        seen = []

        def factory():
            sock = FakeUdpSocket(
                lambda txid, qname, qtype: make_dns_response(
                    txid, qname, qtype,
                    [(15, mx_rdata(10, "mail.example.com"))]))
            orig_sendto = sock.sendto

            def sendto(packet, addr):
                seen.append(addr)
                return orig_sendto(packet, addr)

            sock.sendto = sendto
            return sock

        client = ev.DnsClient(server="2001:4860:4860::8888",
                              socket_factory=factory)
        hosts, _fallback = client.get_mx("example.com")
        self.assertEqual(hosts, ["mail.example.com"])
        self.assertTrue(seen, "no DNS query was sent")
        self.assertEqual(seen[0][0], "2001:4860:4860::8888")

    def test_dns_server_setting_validation(self):
        value, valid, _clamped = ev.coerce_setting("dns_server",
                                         "2001:4860:4860::8888")
        self.assertTrue(valid, "a valid IPv6 DNS server must be accepted")
        self.assertEqual(value, "2001:4860:4860::8888")
        _value, valid, _clamped = ev.coerce_setting("dns_server", "not a host!!")
        self.assertFalse(valid, "a nonsense DNS server must be rejected")
        value, valid, _clamped = ev.coerce_setting("dns_server", "dns.example.com")
        self.assertTrue(valid, "a hostname DNS server must be accepted")


# ------------------------------------------------------------------
# M5 -- EDNS0 with a FORMERR fallback
# ------------------------------------------------------------------
class TestEdns0(unittest.TestCase):
    def test_query_carries_opt_record(self):
        packet, _txid = ev.build_dns_query("example.com", 15)
        _txid2, _flags, _qd, _an, _ns, arcount = struct.unpack(
            ">HHHHHH", packet[:12])
        self.assertEqual(arcount, 1, "query must carry one additional record")
        opt = packet[-11:]
        self.assertEqual(opt[0:1], b"\x00", "OPT owner must be the root")
        rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", opt[1:11])
        self.assertEqual(rtype, 41, "additional record must be OPT (41)")
        self.assertEqual(rclass, 1232,
                         "OPT must advertise a 1232-byte UDP payload")
        self.assertEqual(rdlen, 0)

    def test_query_without_edns_has_no_opt(self):
        packet, _txid = ev.build_dns_query("example.com", 15, edns=False)
        arcount = struct.unpack(">H", packet[10:12])[0]
        self.assertEqual(arcount, 0)

    def test_formerr_falls_back_without_edns(self):
        """A server answering FORMERR to the EDNS0 query must be
        retried without EDNS0 instead of failing the lookup."""
        attempts = []

        class FormerrSocket(FakeUdpSocket):
            def recvfrom(self, _size):
                txid = struct.unpack(">H", self.sent[:2])[0]
                arcount = struct.unpack(">H", self.sent[10:12])[0]
                attempts.append(arcount)
                offset = 12
                labels = []
                while self.sent[offset] != 0:
                    ln = self.sent[offset]
                    offset += 1
                    labels.append(
                        self.sent[offset:offset + ln].decode("ascii"))
                    offset += ln
                offset += 1
                qtype = struct.unpack(">H", self.sent[offset:offset + 2])[0]
                qname = ".".join(labels)
                if arcount == 1:
                    return make_dns_response(txid, qname, qtype, [],
                                             flags=0x8181), ("8.8.8.8", 53)
                return make_dns_response(
                    txid, qname, qtype,
                    [(15, mx_rdata(10, "mail.example.com"))]), ("8.8.8.8", 53)

        client = ev.DnsClient(socket_factory=lambda: FormerrSocket(None))
        hosts, _fallback = client.get_mx("example.com")
        self.assertEqual(hosts, ["mail.example.com"])
        self.assertEqual(attempts, [1, 0],
                         "FORMERR must trigger exactly one retry without EDNS0")

    def test_badvers_falls_back_without_edns(self):
        """BADVERS (extended rcode 16, in the OPT record's TTL) is
        the same class of refusal as FORMERR."""
        attempts = []

        def badvers_response(txid, qname, qtype):
            header = struct.pack(">HHHHHH", txid, 0x8180, 1, 0, 0, 1)
            qname_wire = b""
            for label in qname.rstrip(".").split("."):
                encoded = label.encode("idna")
                qname_wire += struct.pack("B", len(encoded)) + encoded
            qname_wire += b"\x00"
            question = qname_wire + struct.pack(">HH", qtype, 1)
            opt = b"\x00" + struct.pack(">HHIH", 41, 1232, 1 << 24, 0)
            return header + question + opt

        class BadversSocket(FakeUdpSocket):
            def recvfrom(self, _size):
                txid = struct.unpack(">H", self.sent[:2])[0]
                arcount = struct.unpack(">H", self.sent[10:12])[0]
                attempts.append(arcount)
                offset = 12
                labels = []
                while self.sent[offset] != 0:
                    ln = self.sent[offset]
                    offset += 1
                    labels.append(
                        self.sent[offset:offset + ln].decode("ascii"))
                    offset += ln
                offset += 1
                qtype = struct.unpack(">H", self.sent[offset:offset + 2])[0]
                qname = ".".join(labels)
                if arcount == 1:
                    return badvers_response(txid, qname, qtype), ("8.8.8.8", 53)
                return make_dns_response(
                    txid, qname, qtype,
                    [(15, mx_rdata(10, "mail.example.com"))]), ("8.8.8.8", 53)

        client = ev.DnsClient(socket_factory=lambda: BadversSocket(None))
        hosts, _fallback = client.get_mx("example.com")
        self.assertEqual(hosts, ["mail.example.com"])
        self.assertEqual(attempts, [1, 0])


# ------------------------------------------------------------------
# L10 -- a CNAME chain longer than 3 hops is Unknown, not false Invalid
# ------------------------------------------------------------------
class TestCnameExhausted(unittest.TestCase):
    def _chain_socket(self):
        hop = {"n": 0}

        class ChainSocket(FakeUdpSocket):
            def recvfrom(self, _size):
                txid = struct.unpack(">H", self.sent[:2])[0]
                offset = 12
                labels = []
                while self.sent[offset] != 0:
                    ln = self.sent[offset]
                    offset += 1
                    labels.append(
                        self.sent[offset:offset + ln].decode("ascii"))
                    offset += ln
                offset += 1
                qtype = struct.unpack(">H", self.sent[offset:offset + 2])[0]
                qname = ".".join(labels)
                hop["n"] += 1
                target = f"hop{hop['n']}.example.com"
                return make_dns_response(
                    txid, qname, qtype, [(5, cname_rdata(target))]), \
                    ("8.8.8.8", 53)

        return ChainSocket(None)

    def test_dns_client_raises_on_exhausted_chain(self):
        client = ev.DnsClient(socket_factory=self._chain_socket)
        with self.assertRaises(ev.DnsCnameExhausted):
            client.query("example.com", 15)

    def test_verifier_reports_unknown_dns_cname(self):
        class CnameDns:
            def get_mx_info(self, _domain):
                raise ev.DnsCnameExhausted("CNAME chain exhausted")

            def get_txt(self, _domain):
                return []

        verifier = ev.Verifier(settings={}, dns_client=CnameDns(),
                                probe_factory=lambda _host: FakeProbe())
        result = verifier.verify("sara@example.com")
        self.assertEqual(result["verdict"], "Unknown")
        self.assertEqual(result["reason_code"], "dns_cname")


# ------------------------------------------------------------------
# M4 -- Stop / Pause during the courtesy delay must run no more probes
# ------------------------------------------------------------------
class RecordingVerifier:
    def __init__(self, delay=0.05):
        self.calls = []
        self.delay = delay

    def verify(self, email):
        self.calls.append(email)
        time.sleep(self.delay)
        return {"email": email, "verdict": "Valid",
                "reason_code": "smtp_250", "reason": "ok",
                "smtp_code": 250, "mx_host": "mail.example.com",
                "duration_ms": 1, "checks": {"syntax": True},
                "checked_at": "2026-12-15 04:00:00"}


class TestInterruptibleDelay(unittest.TestCase):
    def test_stop_during_courtesy_delay_runs_no_more_probes(self):
        verifier = RecordingVerifier()
        bulk = ev.BulkVerifier(verifier,
                               ["a@example.com", "b@example.com"],
                               courtesy_delay=0.6, concurrency=1)
        bulk.start()
        time.sleep(0.25)  # first probe done, second is in its delay
        bulk.stop()
        bulk.wait(timeout=3.0)
        self.assertEqual(verifier.calls, ["a@example.com"],
                         "Stop during the courtesy delay must not run "
                         "one more probe")

    def test_pause_during_courtesy_delay_holds_the_probe(self):
        verifier = RecordingVerifier()
        bulk = ev.BulkVerifier(verifier,
                               ["a@example.com", "b@example.com"],
                               courtesy_delay=0.6, concurrency=1)
        bulk.start()
        time.sleep(0.25)  # first probe done, second is in its delay
        bulk.pause()
        time.sleep(0.9)  # longer than the whole delay
        self.assertEqual(verifier.calls, ["a@example.com"],
                         "Pause during the courtesy delay must hold "
                         "the pending probe")
        bulk.resume()
        deadline = time.time() + 3.0
        while len(verifier.calls) < 2 and time.time() < deadline:
            time.sleep(0.05)
        bulk.stop()
        bulk.wait(timeout=3.0)
        self.assertEqual(verifier.calls,
                         ["a@example.com", "b@example.com"],
                         "the held probe must run after Resume")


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
    def wrap_socket(self, sock, server_hostname=None):
        return sock


# ------------------------------------------------------------------
# L1 -- STARTTLS after a HELO fallback
# ------------------------------------------------------------------
class TestStarttlsAfterHelo(unittest.TestCase):
    def test_helo_advertising_starttls_upgrades(self):
        script = [
            "220 mx.example.com ready",
            "500 EHLO not understood",
            "250 mx.example.com STARTTLS",
            "220 ready for TLS",
            "250 mx.example.com",
            "250 sender ok",
            "250 recipient ok",
            "221 bye",
        ]
        sock = StatefulSmtpSocket(script)
        probe = ev.SmtpProbe("mail.example.com",
                             socket_factory=lambda: sock,
                             use_starttls=True,
                             ssl_context=FakeSslContext())
        result = probe.probe("sara@example.com", "verify@example.com")
        self.assertTrue(result["tls"],
                        "STARTTLS advertised after HELO must be used")
        self.assertEqual(result["smtp_code"], 250)
        self.assertIn("STARTTLS", sock.sent)
        self.assertTrue(any(s.startswith("EHLO") for s in sock.sent),
                        "EHLO must be re-issued on the TLS connection")


# ------------------------------------------------------------------
# L2 -- restore safety copies must not collide within the same second
# ------------------------------------------------------------------
class TestRestoreSafetyCopy(TempStoreCase):
    def test_two_restores_same_second_keep_both_safety_copies(self):
        store = ev.Store()
        store.data["results"] = []
        store.save()
        backup_path = os.path.join(self.tmp.name, "backup.json")
        with open(backup_path, "w", encoding="utf-8") as fh:
            json.dump(store.data, fh)
        safety1 = store.restore(backup_path)
        safety2 = store.restore(backup_path)
        self.assertNotEqual(safety1, safety2,
                            "two restores in the same second must not "
                            "overwrite each other's safety copy")
        self.assertTrue(os.path.exists(safety1))
        self.assertTrue(os.path.exists(safety2))


# ------------------------------------------------------------------
# L3 -- blank import lines are skipped, not counted invalid
# ------------------------------------------------------------------
class TestBlankImportLines(unittest.TestCase):
    def test_blank_lines_not_counted_invalid(self):
        emails, summary = ev.parse_import_detailed(
            "sara@example.com\n\n\nbob@example.com\n")
        self.assertEqual(emails, ["sara@example.com", "bob@example.com"])
        self.assertEqual(summary["invalid_rows"], [],
                         "blank lines are not bad data and must not "
                         "inflate the invalid count")

    def test_nonempty_short_rows_still_counted(self):
        emails, summary = ev.parse_import_detailed(
            "Name,Email\nSara,sara@example.com\nBob\n")
        self.assertEqual(emails, ["sara@example.com"])
        self.assertEqual(len(summary["invalid_rows"]), 1)


# ------------------------------------------------------------------
# L11 -- dropped non-dict list entries must warn, like results do
# ------------------------------------------------------------------
class TestNonDictListsWarning(TempStoreCase):
    def test_non_dict_list_entries_produce_a_warning(self):
        payload = ev.default_data()
        payload["lists"] = ["not-a-dict", ev.new_list("Good", ["a@example.com"])]
        with open(ev.DATA_FILE, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        store = ev.Store()
        self.assertEqual(len(store.data["lists"]), 1)
        self.assertIn("non-dict list", store.load_warning,
                      "dropping a non-dict list must warn, mirroring "
                      "the non-dict results warning")


# ------------------------------------------------------------------
# M3 -- one shared Verifier means one catch-all probe per domain
# ------------------------------------------------------------------
class TestSharedCatchallCache(unittest.TestCase):
    def test_one_verifier_probes_catchall_once_per_domain(self):
        probe = FakeProbe()

        class _Dns:
            def get_mx_info(self, _domain):
                return ["mail.example.com"], False, False

            def get_txt(self, _domain):
                return []

        verifier = ev.Verifier(settings={}, dns_client=_Dns(),
                                probe_factory=lambda _host: probe)
        verifier.verify("a@example.com")
        verifier.verify("b@example.com")
        catchall_calls = [c for c in probe.calls
                          if c.startswith("evprobe-")]
        self.assertEqual(len(catchall_calls), 1,
                         "a shared Verifier must probe catch-all once "
                         "per domain, not once per address")


if __name__ == "__main__":
    unittest.main()
