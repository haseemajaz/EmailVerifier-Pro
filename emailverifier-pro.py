#!/usr/bin/env python3
"""
EmailVerifier Pro
=================
Copyright (c) 2026 Tetra Technology. Licensed under the Apache
License, Version 2.0.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
implied. See the License for the specific language governing
permissions and limitations under the License.

A Windows / macOS / Linux desktop email verifier, companion to
MailForge Pro. It NEVER sends an email. Verification is syntax
+ DNS + an SMTP handshake probe only (HELO, MAIL FROM with a
user-configured probe sender, RCPT TO, QUIT). Many providers
block or greylist probes, so an inconclusive probe is reported
honestly as Unknown -- never guessed as Valid or Invalid.

Features
--------
- Syntax validation (RFC 5322-ish, length limits, no consecutive
  dots, IDN / punycode via the stdlib idna codec)
- Minimal DNS client (stdlib socket + struct only): MX lookup
  with A/AAAA fallback, TXT lookup for SPF/DMARC presence,
  TCP retry when a UDP reply is truncated (TC bit). A CNAME
  answer is followed (max 3 hops) instead of reading as "no
  MX". TXT results are cached per domain and a failed TXT
  lookup reports "not checked", never a false "not found".
  Configurable server, port, timeout and retries. No dnspython.
  Null MX (RFC 7505) is honoured -- a domain that accepts no
  mail is never probed at its web IP.
- SMTP probe: banner, EHLO/HELO, optional STARTTLS when the
  server advertises it (off by default; TLS is only ever
  reported when it was actually negotiated), MAIL FROM with
  your probe sender, RCPT TO, QUIT. After a STARTTLS upgrade
  EHLO is re-issued on the TLS connection (RFC 3207) before
  MAIL FROM, as most servers require. Configurable port
  (default 25 — try 587 with STARTTLS if port 25 is blocked
  on your network) and IPv6-capable. Parses 250/550/551/553/
  450/451/452 and, honestly, 530 (STARTTLS required), 552
  (mailbox full -- the mailbox exists) and 554/500/501/503
  (inconclusive, never Invalid). Catch-all detection is
  three-state (yes / no / unknown): a greylisted catch-all
  probe is Risky, never a false Valid. Curated
  disposable-domain, free-provider and role-account lists.
  Role / Free flags are preserved in the reason even when the
  probe rejects the address.
- Verdicts: Valid, Invalid, Risky, Disposable, Unknown, Role,
  Free. Every result carries a reason code, a human reason, the
  SMTP code, the MX host used and the check duration.
- Bulk verification: threaded worker pool (1-10, default 3),
  pause / resume / stop, progress, per-domain MX cache, courtesy
  delay between probes to the same domain, dedup on import.
- Local data in emailverifier_data.json next to the app (schema
  v1), atomic saves, rotating backups (keep 7).
- Light and dark themes, sortable tables, formula-safe CSV export.

Requirements: Python 3.9+ only. No pip installs - stdlib only
(tkinter, socket, struct, smtplib-free raw SMTP, csv, json,
threading).

Run:  python emailverifier-pro.py
      (on Windows: double-click RUN.bat, or `py emailverifier-pro.py`)

Responsible use: verify only lists you own or have consent to
contact, and respect provider terms. Probing an MX is a polite
handshake that stops before any message is sent, but hammering
a server is not polite -- keep concurrency low and the courtesy
delay on.
"""
import collections
import csv
import io
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import ssl
import struct
import string
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
except Exception:  # headless test/CI environments without Tk
    tk = None
    filedialog = messagebox = simpledialog = ttk = None

APP_NAME = "EmailVerifier Pro"
APP_COPYRIGHT = ("Copyright (c) 2026 Tetra Technology. Licensed under "
                 "the Apache License, Version 2.0.")
APP_OWNER = "Tetra Technology"
APP_VERSION = "2.0.0"
SCHEMA_VERSION = 1
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "emailverifier_data.json")
DATA_FILE_EXAMPLE = os.path.join(BASE_DIR, "emailverifier_data.example.json")

# ------------------------------------------------------------------
# Curated lists (fictional / well-known public providers only).
# Disposable list: commonly seen throwaway-mail domains. It is a
# heuristic, not a blocklist -- a domain can leave the list, and
# new disposable services appear constantly. The app reports the
# verdict as Disposable with the domain named, so the user can
# judge for themselves.
# ------------------------------------------------------------------
DISPOSABLE_DOMAINS = frozenset([
    "10minutemail.com", "10minutemail.net", "20minutemail.com",
    "33mail.com", "anonbox.net", "burnermail.io", "byom.de",
    "crazymailing.com", "dispostable.com", "dropmail.me",
    "emailondeck.com", "fakeinbox.com", "fakemailgenerator.com",
    "getnada.com", "gishpuppy.com", "gorillaswithfriends.com",
    "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
    "harakirimail.com", "hidemail.us", "incognitomail.com",
    "inboxkitten.com", "jetable.org", "klzlk.com", "mailcatch.com",
    "maildrop.cc", "mailinator.com", "mailinator.net",
    "mailnesia.com", "mailsac.com", "mailtemp.info",
    "mail-tester.com", "mintemail.com", "moakt.com", "mohmal.com",
    "mytemp.email", "nada.ltd", "objectmail.com", "opayq.com",
    "outlookbox.com", "pokemail.net", "protonmailbox.com",
    "quickinbox.com", "randomail.net", "sharklasers.com",
    "sibmail.com", "spam4.me", "spamgourmet.com", "spambog.com",
    "spambox.us", "spamfree24.org", "spamhole.com", "spamify.com",
    "spaml.de", "spammotel.com", "spamtrail.com", "supermailer.info",
    "tempail.com", "tempinbox.com", "tempmail.com", "tempmail.net",
    "tempmailaddress.com", "tempmailo.com", "temp-mail.org",
    "temp-mail.ru", "tempomail.fr", "throwawaymail.com",
    "trashmail.com", "trashmail.net", "trashmail.org",
    "trash-mail.com", "trashmailer.com", "trbvm.com",
    "wegwerfmail.de", "wegwerfmail.net", "yopmail.com",
    "yopmail.fr", "yopmail.net", "zippymail.info",
    "mailmetrash.com", "mytrashmail.com", "tempr.email",
    "disposablemail.com", "guerrillamail.biz", "guerrillamail.de",
    "mailforspam.com", "spambox.me", "tempemail.net",
])

FREE_DOMAINS = frozenset([
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
    "hotmail.co.uk", "live.com", "live.co.uk", "msn.com",
    "yahoo.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de",
    "yahoo.ca", "yahoo.com.au", "ymail.com", "rocketmail.com",
    "aol.com", "aim.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "protonmail.ch",
    "tutanota.com", "tutanota.de", "tutamail.com",
    "mail.com", "gmx.com", "gmx.de", "gmx.net", "web.de",
    "zoho.com", "zohomail.com", "yandex.com", "yandex.ru",
    "mail.ru", "inbox.ru", "bk.ru", "list.ru",
])

ROLE_LOCALS = frozenset([
    "admin", "administrator", "abuse", "billing", "careers",
    "contact", "customerservice", "customercare", "enquiries",
    "feedback", "finance", "help", "helpdesk", "hr", "humanresources",
    "info", "inquiries", "jobs", "legal", "mail", "marketing",
    "media", "newsletter", "noc", "noreply", "no-reply",
    "office", "orders", "postmaster", "press", "privacy",
    "recruitment", "sales", "security", "service", "support",
    "team", "tech", "webmaster", "welcome",
])

# Verdicts, in display order.
VERDICTS = ["Valid", "Invalid", "Risky", "Disposable", "Unknown",
            "Role", "Free"]

VERDICT_COLOURS = {
    "Valid": "#1a7f37", "Invalid": "#cf222e", "Risky": "#9a6700",
    "Disposable": "#8250df", "Unknown": "#59636e", "Role": "#0969da",
    "Free": "#1a7f37",
}

# Brighter variants for the Dark theme (the Light colours are
# too dark to read on a dark row background).
VERDICT_COLOURS_DARK = {
    "Valid": "#3fb950", "Invalid": "#f85149", "Risky": "#d29922",
    "Disposable": "#bc8cff", "Unknown": "#8b949e", "Role": "#58a6ff",
    "Free": "#3fb950",
}

# ------------------------------------------------------------------
# Themes (same visual language as MailForge Pro: full palettes,
# scrollbars everywhere, empty-state guidance).
# ------------------------------------------------------------------
THEMES = {
    "Light": {
        "bg": "#f6f8fa", "surface": "#ffffff", "surface_muted": "#eaeef2",
        "text": "#1f2328", "muted": "#59636e", "border": "#d0d7de",
        "accent": "#0969da", "on_accent": "#ffffff",
        "success": "#1a7f37", "danger": "#cf222e", "warning": "#9a6700",
        "input_bg": "#ffffff", "input_text": "#1f2328",
        "tree_bg": "#ffffff", "tree_text": "#1f2328",
        "tree_sel_bg": "#0969da", "tree_sel_text": "#ffffff",
    },
    "Dark": {
        "bg": "#0d1117", "surface": "#161b22", "surface_muted": "#21262d",
        "text": "#e6edf3", "muted": "#8b949e", "border": "#30363d",
        "accent": "#2f81f7", "on_accent": "#ffffff",
        "success": "#3fb950", "danger": "#f85149", "warning": "#d29922",
        "input_bg": "#0d1117", "input_text": "#e6edf3",
        "tree_bg": "#161b22", "tree_text": "#e6edf3",
        "tree_sel_bg": "#1f6feb", "tree_sel_text": "#ffffff",
    },
}

DEFAULT_SETTINGS = {
    "probe_sender": "verify@example.com",
    "smtp_timeout": 10,
    "dns_timeout": 5,
    "dns_retries": 2,
    "dns_server": "8.8.8.8",
    "dns_port": 53,
    "smtp_port": 25,
    "use_starttls": False,
    "concurrency": 3,
    "courtesy_delay": 1.0,
    "theme": "Light",
    "catch_all_probe": True,
    "check_spf_dmarc": True,
    "skip_verified": False,
    "skip_verified_days": 30,
}

# Setting validation (M10): (kind, bounds). Used by Store.load
# to coerce-or-reject hand-edited settings instead of crashing
# later at bulk start. "data_file" and "onboarding.seen_first_run"
# were dead settings in v1.0 and are removed in v1.1, not wired.
SETTING_SPECS = {
    "probe_sender": ("str", None),
    "dns_server": ("dns_server", None),
    "dns_port": ("int", (1, 65535)),
    "smtp_timeout": ("int", (1, 120)),
    "dns_timeout": ("int", (1, 120)),
    "dns_retries": ("int", (0, 5)),
    "smtp_port": ("int", (1, 65535)),
    "concurrency": ("int", (1, 10)),
    "courtesy_delay": ("float", (0.0, 60.0)),
    "theme": ("theme", None),
    "catch_all_probe": ("bool", None),
    "check_spf_dmarc": ("bool", None),
    "use_starttls": ("bool", None),
    "skip_verified": ("bool", None),
    "skip_verified_days": ("int", (1, 365)),
}


def _is_valid_dns_server(value):
    """A DNS server setting is an IPv4/IPv6 literal or a hostname
    (M2). Anything else -- spaces, punctuation, an empty string --
    is not a server and must be refused with a clear error,
    instead of silently breaking every DNS lookup."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or len(text) > 253:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    labels = text.split(".")
    if len(labels) >= 2 and all(label.isdigit() for label in labels):
        # Looks like an IPv4 attempt -- a fat-fingered 8.8.8.8 --
        # but ip_address() already rejected it above: refuse,
        # instead of accepting it as a hostname and then breaking
        # every DNS lookup with no warning (M1). A single numeric
        # label ("123") stays allowed; a hostname such as
        # dns.example.com is unaffected.
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch in "-_" for ch in label):
            return False
    return True


def coerce_setting(key, value):
    '''Return (coerced_value, is_valid, was_clamped). Invalid
    values fall back to the default for that key. A numeric value
    outside its range is clamped into range and reported as
    clamped (v1.6 L2) -- it is still usable, but the user must be
    told the stored value is not the one they typed, instead of
    the change happening silently. A non-integral float for an
    int setting is truncated by the conversion (10.9 -> 10) and
    reported the same way (v1.8 L1); 10.0 is already 10, so it
    is not reported. A non-finite number (Infinity, -Infinity,
    1e400 -- all legal JSON) is invalid, not a crash (v1.8 M1):
    int(inf) raises OverflowError, which int() and float() can
    both raise on huge values, so it is caught alongside
    TypeError/ValueError.'''
    default = DEFAULT_SETTINGS[key]
    kind, bounds = SETTING_SPECS[key]
    if kind == "bool":
        if isinstance(value, bool):
            return value, True, False
        return default, False, False
    if kind == "str":
        if isinstance(value, str):
            return value, True, False
        return default, False, False
    if kind == "dns_server":
        if _is_valid_dns_server(value):
            return value.strip(), True, False
        return default, False, False
    if kind == "theme":
        if isinstance(value, str) and value in THEMES:
            return value, True, False
        return default, False, False
    if kind == "int":
        if isinstance(value, bool):
            return default, False, False
        try:
            number = int(value)
        except (TypeError, ValueError, OverflowError):
            return default, False, False
        low, high = bounds
        coerced = max(low, min(high, number))
        truncated = isinstance(value, float) and value != number
        return coerced, True, coerced != number or truncated
    if kind == "float":
        if isinstance(value, bool):
            return default, False, False
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            return default, False, False
        low, high = bounds
        coerced = max(low, min(high, number))
        return coerced, True, coerced != number
    return default, False, False


def _setting_change_kind(key, value, coerced):
    """Classify how coerce_setting() changed a stored setting value.

    Returns "clamped" when the range bound did the changing,
    "truncated" when only the int conversion of a non-integral
    float changed it, or None when the value was unchanged.
    A non-finite float is clamped, never truncated (v1.9 M1):
    int(inf) raises OverflowError and int(nan) raises
    ValueError, so the finiteness check comes before any int()
    call -- and a non-finite float has no fractional part to
    truncate anyway, it was clamped to a range bound. A value
    that was both truncated and clamped (9999.5 -> 120) is a
    clamp: the stored value is the range bound, so calling it
    "truncated to whole numbers" would be wrong (v1.9 L1).
    """
    kind = SETTING_SPECS[key][0]
    if kind == "int" and isinstance(value, float) \
            and math.isfinite(value) and value != int(value):
        # The int conversion truncated it; but when the range
        # clamp also applied, the stored value is the range
        # bound and the change is a clamp.
        return "clamped" if coerced != int(value) else "truncated"
    return "clamped" if coerced != value else None


def validate_data_payload(raw):
    '''Check a loaded/restored data payload has the right shape.
    Raises ValueError with a human reason when it does not.'''
    if not isinstance(raw, dict):
        raise ValueError("data file is not a JSON object")
    if "schema_version" in raw and not isinstance(raw["schema_version"], int):
        raise ValueError("'schema_version' must be a whole number")
    if isinstance(raw.get("schema_version"), int) \
            and raw["schema_version"] > SCHEMA_VERSION:
        # A backup from a newer app version must be refused
        # explicitly, not silently accepted (L12): its data
        # shape may mean something this version does not know.
        raise ValueError(
            f"'schema_version' {raw['schema_version']} is newer than "
            f"this app supports (v{SCHEMA_VERSION})")
    if "settings" in raw and not isinstance(raw["settings"], dict):
        raise ValueError("'settings' must be an object")
    for key in ("lists", "results"):
        if key in raw and not isinstance(raw[key], list):
            raise ValueError(f"'{key}' must be a list")
    return True


def default_data():
    return {
        "schema_version": SCHEMA_VERSION,
        "settings": dict(DEFAULT_SETTINGS),
        "lists": [],
        "results": [],
    }


# ------------------------------------------------------------------
# Syntax validation
# ------------------------------------------------------------------
LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")


def split_email(email):
    """Return (local, domain) or (None, None) if not splittable."""
    if not isinstance(email, str):
        return None, None
    email = email.strip()
    if email.count("@") != 1:
        return None, None
    local, domain = email.rsplit("@", 1)
    return local, domain


def validate_syntax(email):
    """Validate an address shape. Returns (ok, code, reason).

    Codes: ok, empty, too_long, no_at, multiple_at, local_empty,
    local_too_long, local_bad_char, local_dot, domain_empty,
    domain_too_long, domain_dot, domain_label, domain_tld,
    domain_idn, domain_hyphen.
    """
    if not isinstance(email, str) or not email.strip():
        return False, "empty", "Address is empty."
    addr = email.strip()
    if len(addr) > 254:
        return False, "too_long", "Address is longer than 254 characters."
    if "@" not in addr:
        return False, "no_at", "Address has no '@' sign."
    if addr.count("@") != 1:
        return False, "multiple_at", "Address has more than one '@' sign."
    local, domain = addr.rsplit("@", 1)
    if not local:
        return False, "local_empty", "Nothing before the '@' sign."
    if len(local) > 64:
        return False, "local_too_long", "Local part is longer than 64 characters."
    if local.startswith('"'):
        return False, "local_quoted", ("Quoted local parts are not supported "
                                       "by this verifier -- use an unquoted "
                                       "address.")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False, "local_dot", ("Local part must not start or end with a "
                                    "dot, or contain consecutive dots.")
    if not LOCAL_RE.match(local):
        return False, "local_bad_char", "Local part contains an invalid character."
    if not domain:
        return False, "domain_empty", "Nothing after the '@' sign."
    # A trailing dot is a valid fully-qualified domain name
    # (sara@example.com.) -- strip the one trailing dot and
    # validate the rest. Two trailing dots stay invalid.
    if domain.endswith("."):
        domain = domain[:-1]
        if not domain:
            return False, "domain_empty", "Nothing after the '@' sign."
    if len(domain) > 253:
        return False, "domain_too_long", "Domain is longer than 253 characters."
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False, "domain_dot", ("Domain must not start or end with a dot, "
                                     "or contain consecutive dots.")
    # IDN: encode each label with the stdlib idna codec; a failure
    # means the domain is not a valid internationalised domain.
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return False, "domain_idn", "Domain is not valid IDN (punycode encoding failed)."
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return False, "domain_tld", "Domain needs at least a name and a TLD."
    for label in labels:
        if not label or len(label) > 63:
            return False, "domain_label", "A domain label is empty or longer than 63 characters."
        if not LABEL_RE.match(label):
            return False, "domain_label", "A domain label has an invalid character or hyphen placement."
    tld = labels[-1]
    # A punycode TLD (xn--p1ai, ".рф") contains digits and
    # hyphens, so isalpha() rejects it even though the IDN
    # encoding just succeeded (L8).
    if len(tld) < 2 or not (tld.isalpha() or tld.startswith("xn--")):
        return False, "domain_tld", "Top-level domain must be at least 2 letters."
    return True, "ok", "Syntax looks valid."


def is_disposable(email_or_domain):
    domain = email_or_domain.strip().lower()
    if "@" in domain:
        domain = domain.rsplit("@", 1)[1]
    return domain in DISPOSABLE_DOMAINS


def is_free_provider(email_or_domain):
    domain = email_or_domain.strip().lower()
    if "@" in domain:
        domain = domain.rsplit("@", 1)[1]
    return domain in FREE_DOMAINS


def is_role_account(email):
    local, _domain = split_email(email)
    if local is None:
        return False
    return local.strip().lower() in ROLE_LOCALS


def _strip_single_trailing_dot(domain):
    """Remove one trailing dot from a domain -- the root dot of a
    fully-qualified domain name (sara@example.com.). A second dot
    is left in place, so "example.com.." stays distinct and
    invalid instead of being silently repaired (v1.2 M1). This is
    the one normalisation point for the trailing dot: every other
    helper that strips it calls this, it is never re-implemented
    ad hoc."""
    if domain.endswith("."):
        return domain[:-1]
    return domain


def normalise_email(email):
    """Lower-case the domain, keep the local part as typed, and
    drop the single valid trailing FQDN dot (v1.6 L1): a stored
    "a@example.com." is the same address as "a@example.com". A
    double dot is left alone -- it stays distinct/invalid."""
    local, domain = split_email(email)
    if local is None:
        return email.strip() if isinstance(email, str) else email
    return local + "@" + _strip_single_trailing_dot(domain.lower())


def dedupe_emails(emails):
    """Deduplicate case-insensitively, preserving first-seen order.

    Returns (unique_list, duplicate_count).
    """
    seen = set()
    unique = []
    dupes = 0
    for item in emails:
        if not isinstance(item, str):
            continue
        addr = item.strip()
        if not addr:
            continue
        # Normalise once here (v1.6 L1): the dedupe key and the
        # stored address are the same normalised form, so
        # "a@example.com." dedupes against "a@example.com" and
        # is stored without the dot. A double dot is left alone
        # by normalise_email, so it stays a distinct address.
        normalised = normalise_email(addr)
        key = normalised.lower()
        if key in seen:
            dupes += 1
            continue
        seen.add(key)
        unique.append(normalised)
    return unique, dupes


def csv_safe(value):
    """Make a value safe for CSV/Excel: neutralise formula injection.

    A cell starting with =, +, -, @, tab or carriage return (after
    optional leading whitespace) is prefixed with a single quote,
    and leading whitespace is preserved after the quote so the
    visible value is unchanged.
    """
    text = "" if value is None else str(value)
    if not text:
        return text
    # A leading tab / CR is itself a formula trigger in Excel, so
    # the raw first character counts, not only the first character
    # after stripping whitespace. Likewise a formula trigger after
    # any leading whitespace/control characters (including a
    # zero-width space) must be quoted -- that is the first
    # non-space/control character that decides.
    if text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    stripped = text.lstrip(" \t\r\n\v\f\u200b\ufeff")
    if stripped and stripped[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


EMAIL_HEADER_NAMES = frozenset([
    "email", "e-mail", "e_mail", "address", "email address", "mail",
    "e-mail address", "email_address", "contact email", "email addr",
    "e-mail addr", "mail address", "emailaddress", "e_mail_address",
    "contact e-mail", "e-mail-address", "email-address",
])


def _detect_delimiter(sample):
    """Sniff , ; or tab from a sample; fall back to the most
    frequent of the three in the first lines."""
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        if dialect.delimiter in (",", ";", "\t"):
            return dialect.delimiter
    except csv.Error:
        pass
    lines = sample.splitlines()[:5]
    counts = {d: sum(ln.count(d) for ln in lines) for d in (",", ";", "\t")}
    best = max(counts, key=counts.get)
    return best if counts[best] > 0 else ","


def parse_import_detailed(text):
    """Parse TXT/CSV import text.

    Returns (emails, summary) where summary has delimiter,
    header (recognised email-column name or ""), header_recognised
    and invalid_rows [(line_number, cell)] -- rows in the email
    column that do not look like addresses. Invalid rows are
    still returned in `emails` (they report Invalid syntax when
    verified, as v1.0 did); they are reported, never silently
    dropped.
    """
    summary = {"imported": 0, "delimiter": ",", "header": "",
               "header_recognised": False, "invalid_rows": [], "column": 0}
    if not text:
        return [], summary
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], summary
    delimiter = _detect_delimiter("\n".join(lines[:5]))
    summary["delimiter"] = delimiter
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    except csv.Error:
        rows = None
    if not rows:
        return [], summary
    # Blank lines are not bad data (L3): the lines filter above
    # already drops them for delimiter sniffing, so drop them
    # here too instead of counting each as an invalid "(short
    # row)". Only non-empty short rows are still counted.
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    if not rows:
        return [], summary
    header = [c.strip().lower() for c in rows[0]]
    col = None
    for i, name in enumerate(header):
        if name in EMAIL_HEADER_NAMES:
            col = i
            summary["header"] = name
            summary["header_recognised"] = True
            break
    if col is None:
        # A header row with no '@' anywhere, followed by data
        # rows that do contain '@', is a header even when its
        # name is not recognised (e.g. "Contact").
        if len(rows) > 1 and all("@" not in c for c in rows[0]) \
                and any("@" in c for row in rows[1:] for c in row):
            start = 1
            summary["header"] = header[0] if header else ""
        else:
            start = 0
        # No recognised header: pick the column with the most
        # '@' cells in the data rows (M4). A headerless file
        # like "Sara,sara@example.com" has its addresses in
        # column 1, and column 0 would import names as
        # addresses. Column 0 is only the fallback on a tie
        # or when no cell contains '@' at all.
        best_col, best_count = 0, -1
        width = max((len(row) for row in rows[start:]), default=0)
        for i in range(width):
            count = sum(1 for row in rows[start:]
                        if i < len(row) and "@" in row[i])
            if count > best_count:
                best_col, best_count = i, count
        col = best_col
    else:
        start = 1
    summary["column"] = col
    out = []
    invalid = []
    for rno, row in enumerate(rows[start:], start=start + 1):
        if col >= len(row):
            # A row shorter than the email column is dropped,
            # but it must be counted in the summary (L10) --
            # a ragged CSV otherwise imports fewer addresses
            # than its row count, with no report.
            invalid.append((rno, "(short row)"))
            continue
        cell = row[col].strip()
        if not cell:
            continue
        out.append(cell)
        if "@" not in cell:
            invalid.append((rno, cell))
    summary["imported"] = len(out)
    summary["invalid_rows"] = invalid
    return out, summary


def parse_import_text(text):
    """Parse TXT/CSV import text into a list of raw email strings.

    One address per line for TXT; for CSV, the column whose
    header looks like an email column is used, falling back to
    the first column. Delimiters , ; and tab are recognised.
    See parse_import_detailed() for the import summary.
    """
    emails, _summary = parse_import_detailed(text)
    return emails


# ------------------------------------------------------------------
# Minimal DNS client (UDP, stdlib only)
# ------------------------------------------------------------------
DNS_TYPE_MX = 15
DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28
DNS_TYPE_TXT = 16
DNS_CLASS_IN = 1


def build_dns_query(name, qtype, txid=None, edns=True):
    """Encode a DNS query packet. Returns (packet_bytes, txid).

    With EDNS0 (default, M5) the query carries an OPT record
    advertising a 1232-byte UDP payload, so large TXT answers
    (long SPF/DMARC records) arrive over UDP instead of forcing
    a TC->TCP retry on every large answer. edns=False builds the
    classic query -- the fallback when a server answers FORMERR
    or BADVERS to EDNS0."""
    if txid is None:
        txid = random.randint(0, 65535)
    flags = 0x0100  # recursion desired
    arcount = 1 if edns else 0
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, arcount)
    qname = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        qname += struct.pack("B", len(encoded)) + encoded
    qname += b"\x00"
    question = qname + struct.pack(">HH", qtype, DNS_CLASS_IN)
    if edns:
        # OPT record: root owner, type 41, class = UDP payload
        # size 1232, TTL 0 (no DNSSEC OK), no options.
        question += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)
    return header + question, txid


def _read_dns_name(data, offset):
    """Read a (possibly compressed) DNS name. Returns (name, new_offset)."""
    labels = []
    jumped = False
    next_offset = offset
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS name runs past end of packet")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            hops += 1
            if hops > 10:
                raise ValueError("too many DNS compression hops")
            continue
        offset += 1
        if offset + length > len(data):
            raise ValueError("DNS label runs past end of packet")
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), next_offset


def parse_dns_response(data, qtype):
    """Parse a DNS response packet.

    Returns a list of records: for MX, (preference, exchange);
    for A/AAAA, (address_string,); for TXT, (text,). Raises
    ValueError on a malformed packet, returns [] on NXDOMAIN /
    no-answer (the caller decides what that means).
    """
    if len(data) < 12:
        raise ValueError("DNS response too short")
    _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if flags & 0x0200:  # TC (truncated): the answer did not fit in UDP
        raise ValueError("DNS response truncated (TC bit set)")
    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN
        return []
    if rcode != 0:
        raise ValueError(f"DNS error rcode={rcode}")
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_dns_name(data, offset)
        offset += 4
    results = []
    for _ in range(ancount):
        _name, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("DNS answer truncated")
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata_start = offset
        rdata_end = offset + rdlen
        if rdata_end > len(data):
            raise ValueError("DNS rdata truncated")
        rdata = data[rdata_start:rdata_end]
        if rtype == DNS_TYPE_MX and qtype == DNS_TYPE_MX:
            if len(rdata) < 3:
                raise ValueError("short MX rdata")
            pref = struct.unpack(">H", rdata[:2])[0]
            exchange, _ = _read_dns_name(data, rdata_start + 2)
            results.append((pref, exchange.rstrip(".")))
        elif rtype == DNS_TYPE_A and qtype == DNS_TYPE_A:
            if len(rdata) == 4:
                results.append((".".join(str(b) for b in rdata),))
        elif rtype == DNS_TYPE_AAAA and qtype == DNS_TYPE_AAAA:
            if len(rdata) == 16:
                # Canonical compressed form (2001:db8::1), not the
                # uncompressed colon groups v1.0 produced.
                results.append((ipaddress.IPv6Address(rdata).compressed,))
        elif rtype == DNS_TYPE_TXT and qtype == DNS_TYPE_TXT:
            parts = []
            pos = 0
            while pos < len(rdata):
                ln = rdata[pos]
                pos += 1
                parts.append(rdata[pos:pos + ln].decode("utf-8", "replace"))
                pos += ln
            results.append(("".join(parts),))
        offset = rdata_end
    # Additional section: an OPT record carries the EDNS extended
    # RCODE in the top byte of its TTL (RFC 6891). A non-zero
    # extended RCODE is a refusal -- BADVERS (16) is the one that
    # matters for EDNS0 fallback -- so it must raise like a header
    # RCODE instead of reading as a successful empty answer.
    for _ in range(_ar):
        _name, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        if rtype == 41:  # OPT
            extended = (ttl >> 24) & 0xFF
            if extended:
                raise ValueError(
                    f"DNS error rcode={(extended << 4) | rcode}")
        offset += rdlen
    return results


def _cname_target(data):
    """First CNAME target in a DNS response's answer section,
    or None. Used so a domain reached via CNAME does not read
    as 'no MX' (M5)."""
    if len(data) < 12:
        return None
    try:
        _txid, _flags, qdcount, ancount, _ns, _ar = struct.unpack(
            ">HHHHHH", data[:12])
        offset = 12
        for _ in range(qdcount):
            _name, offset = _read_dns_name(data, offset)
            offset += 4
        for _ in range(ancount):
            _name, offset = _read_dns_name(data, offset)
            if offset + 10 > len(data):
                return None
            rtype, _rclass, _ttl, rdlen = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            rdata_start = offset
            offset += rdlen
            if rtype == 5:  # CNAME
                target, _ = _read_dns_name(data, rdata_start)
                return target.rstrip(".")
    except (ValueError, struct.error):
        return None
    return None


class DnsCnameExhausted(ValueError):
    """A CNAME chain did not resolve within the hop limit.

    Distinct from 'no records': a chain that runs out of hops
    is inconclusive (Unknown), not proof the domain has no MX
    (L10) -- a false Invalid would be the wrong verdict."""


class DnsClient:
    """Minimal UDP DNS client with timeout + retries.

    `socket_factory` is injectable for tests: it must return an
    object with sendto/recv/settimeout/close like a UDP socket.
    The socket family follows the configured server (M2): an
    IPv6 DNS server gets an AF_INET6 socket, and a hostname is
    resolved first -- a valid IPv6 server used to break all DNS.
    """

    def __init__(self, server="8.8.8.8", timeout=5, retries=2,
                 socket_factory=None, port=53, tcp_socket_factory=None):
        self.server = server
        self.timeout = timeout
        self.retries = max(0, retries)
        self.port = port
        self.socket_factory = socket_factory or self._default_socket
        self.tcp_socket_factory = tcp_socket_factory or self._default_tcp_socket
        self._server_addr = None  # (family, sockaddr), resolved lazily

    def _resolve_server(self):
        """(family, sockaddr) for the configured DNS server.

        Resolved once and cached: an IP literal gives its own
        family directly, a hostname is resolved with getaddrinfo.
        An unresolvable server falls back to AF_INET with the raw
        name, so the send fails honestly instead of crashing here.
        """
        if self._server_addr is None:
            try:
                infos = socket.getaddrinfo(self.server, self.port,
                                           socket.AF_UNSPEC,
                                           socket.SOCK_DGRAM)
            except (socket.gaierror, OSError):
                infos = []
            if infos:
                family = infos[0][0]
                self._server_addr = (family, infos[0][4])
            else:
                self._server_addr = (socket.AF_INET,
                                     (self.server, self.port))
        return self._server_addr

    def _default_socket(self):
        family, _addr = self._resolve_server()
        return socket.socket(family, socket.SOCK_DGRAM)

    def _default_tcp_socket(self):
        family, _addr = self._resolve_server()
        return socket.socket(family, socket.SOCK_STREAM)

    def _recv_exact(self, sock, count):
        chunks = []
        remaining = count
        while remaining > 0:
            chunk = sock.recv(remaining)
            if not chunk:
                raise OSError("DNS TCP connection closed early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def query_tcp(self, name, qtype):
        """One DNS query over TCP (2-byte length prefix). Used
        when a UDP reply arrives with the TC bit set."""
        records, _cname = self.query_tcp_ex(name, qtype)
        return records

    def query_tcp_ex(self, name, qtype):
        """Like query_tcp, but also returns the first CNAME
        target in the answer, or None (M5). The reply's
        transaction id is checked against the query's (M9):
        a TCP reply with the wrong txid is rejected, not read.
        TCP needs no EDNS0 (no 512-byte UDP limit), so the
        classic query is sent here."""
        packet, txid = build_dns_query(name, qtype, edns=False)
        sock = self.tcp_socket_factory()
        try:
            sock.settimeout(self.timeout)
            _family, addr = self._resolve_server()
            sock.connect(addr)
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            length = struct.unpack(">H", self._recv_exact(sock, 2))[0]
            data = self._recv_exact(sock, length)
        finally:
            try:
                sock.close()
            except Exception:
                pass
        if len(data) < 2 or struct.unpack(">H", data[:2])[0] != txid:
            raise ValueError("DNS transaction id mismatch")
        return parse_dns_response(data, qtype), _cname_target(data)

    def _query_once(self, name, qtype, use_edns=True):
        """One UDP query sequence (with retries), returning
        (records, cname_target). A truncated (TC) UDP reply is
        retried over TCP instead of being read as a false empty
        answer. A server that answers FORMERR / BADVERS to the
        EDNS0 query is retried once without EDNS0 (M5) -- without
        that fallback EDNS0 would be a regression risk, not an
        improvement. Raises after retries are exhausted."""
        last_error = None
        for _attempt in range(self.retries + 1):
            # A fresh packet -- and therefore a fresh txid -- on
            # every attempt (L5): re-sending the same txid makes
            # a spoofed reply marginally easier to land.
            packet, txid = build_dns_query(name, qtype, edns=use_edns)
            sock = self.socket_factory()
            try:
                sock.settimeout(self.timeout)
                _family, addr = self._resolve_server()
                sock.sendto(packet, addr)
                data, _addr = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError, OSError) as exc:
                last_error = exc
                continue
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
            if len(data) < 2 or struct.unpack(">H", data[:2])[0] != txid:
                last_error = ValueError("DNS transaction id mismatch")
                continue
            try:
                return parse_dns_response(data, qtype), _cname_target(data)
            except ValueError as exc:
                if "truncated" in str(exc):
                    try:
                        return self.query_tcp_ex(name, qtype)
                    except Exception as tcp_exc:
                        last_error = tcp_exc
                        continue
                if use_edns and ("rcode=1" in str(exc)
                                 or "rcode=16" in str(exc)):
                    # FORMERR / BADVERS: this server refuses EDNS0.
                    # Retry once, without it, instead of failing.
                    return self._query_once(name, qtype, use_edns=False)
                raise
        if last_error is not None:
            raise last_error
        return [], None

    def query(self, name, qtype):
        """Return parsed records, or [] on NXDOMAIN / no answer.

        Raises socket.timeout / OSError after retries are exhausted.
        A truncated (TC) UDP reply is retried over TCP instead of
        being read as a false empty answer. A CNAME answer is
        followed (max 3 hops, M5): an MX exchange or A/AAAA
        fallback reached via CNAME is a referral, not an absence.
        A chain that runs out of hops raises DnsCnameExhausted
        (L10) -- inconclusive, never a false empty answer.
        """
        current = name
        for hop in range(4):
            records, cname = self._query_once(current, qtype)
            if records:
                return records
            if not cname:
                return []
            if hop == 3:
                raise DnsCnameExhausted(
                    f"CNAME chain for {name} did not resolve within "
                    "3 hops")
            current = cname
        return []

    def get_mx_info(self, domain):
        """MX hosts sorted by preference; fallback to A/AAAA.

        Returns (hosts, used_fallback, null_mx) where hosts is a
        list of hostnames (or IPs for the A/AAAA fallback).
        null_mx is True when the domain publishes a null MX
        (RFC 7505, preference 0 / exchange "."): it accepts no
        mail, so no A/AAAA fallback is attempted.
        """
        try:
            records = self.query(domain, DNS_TYPE_MX)
        except (socket.timeout, TimeoutError, OSError, ValueError):
            raise
        if any(pref == 0 and not host for pref, host in records):
            return [], False, True
        hosts = [host for _pref, host in sorted(records) if host]
        if hosts:
            return hosts, False, False
        for qtype in (DNS_TYPE_A, DNS_TYPE_AAAA):
            try:
                records = self.query(domain, qtype)
            except (socket.timeout, TimeoutError, OSError, ValueError):
                continue
            addrs = [r[0] for r in records if r]
            if addrs:
                return addrs, True, False
        return [], False, False

    def get_mx(self, domain):
        """MX hosts sorted by preference; fallback to A/AAAA.

        Returns (hosts, used_fallback). See get_mx_info() for
        the null-MX flag, which this wrapper drops for callers
        that only need hosts.
        """
        hosts, fallback, _null_mx = self.get_mx_info(domain)
        return hosts, fallback

    def get_txt(self, domain):
        """TXT records for a domain, or None when the lookup
        itself failed (timeout / refused / truncated-then-failed).
        None is distinct from []: [] means 'no TXT records',
        None means 'not checked' (M2) -- a timeout must never
        read as a definitive 'no SPF/DMARC'."""
        try:
            records = self.query(domain, DNS_TYPE_TXT)
        except (socket.timeout, TimeoutError, OSError, ValueError):
            return None
        return [r[0] for r in records if r]


def spf_dmarc_present(txt_records):
    """Return (spf_present, dmarc_present) from TXT records.

    DMARC is checked by the caller against _dmarc.<domain>; this
    helper just classifies a record list.
    """
    spf = any(r.strip().lower().startswith("v=spf1") for r in txt_records)
    dmarc = any(r.strip().lower().startswith("v=dmarc1") for r in txt_records)
    return spf, dmarc


# ------------------------------------------------------------------
# SMTP probe (raw socket, no email is ever sent)
# ------------------------------------------------------------------
# SMTP reply classes: 2xx success, 4xx temporary, 5xx permanent.
SMTP_TEMPORARY = (450, 451, 452)
# Only these three codes prove the mailbox does not exist.
SMTP_PERMANENT = (550, 551, 553)


def parse_smtp_reply(line):
    """Parse one SMTP reply line -> (code, message) or (None, line).

    Handles multi-line replies (``250-first`` / ``250 last``) by
    returning the code from the first line; the caller reads until
    the line whose separator is a space.
    """
    if not isinstance(line, str):
        line = line.decode("utf-8", "replace") if isinstance(line, bytes) else str(line)
    line = line.strip()
    if len(line) >= 3 and line[:3].isdigit():
        return int(line[:3]), line[4:] if len(line) > 4 else ""
    return None, line


def classify_smtp_code(code):
    """Map an SMTP reply code to (verdict_hint, reason_code, reason)."""
    if code is None:
        return "Unknown", "no_reply", "The mail server gave no usable reply."
    if code == 250:
        return "Valid", "smtp_250", "The mail server accepted the address."
    if code in (450, 451):
        return "Risky", "smtp_greylist", ("The server temporarily refused the "
                                          "probe (greylisting / try again later) -- "
                                          "the address may exist, but this probe "
                                          "cannot prove it.")
    if code == 452:
        return "Risky", "smtp_overloaded", ("The server is temporarily overloaded "
                                            "(452) -- the probe is inconclusive.")
    if code == 550:
        return "Invalid", "smtp_550", "The mail server rejected the address (550)."
    if code == 551:
        return "Invalid", "smtp_551", "The mail server says the user is not local (551)."
    if code == 553:
        return "Invalid", "smtp_553", "The mail server rejected the mailbox name (553)."
    if code == 530:
        return "Unknown", "smtp_starttls_required", (
            "The server requires STARTTLS or authentication before "
            "MAIL FROM (530) -- the probe cannot prove the mailbox. "
            "Enable STARTTLS in Settings or try another SMTP port.")
    if code == 552:
        return "Risky", "smtp_mailbox_full", (
            "The mailbox exists but is full (552) -- the address is "
            "real, delivery would bounce for now.")
    if code == 554:
        return "Risky", "smtp_554", (
            "The server refused the transaction (554) -- inconclusive; "
            "the mailbox may exist.")
    if code == 500:
        return "Unknown", "smtp_500", (
            "The server gave a syntax error (500) -- inconclusive.")
    if code == 501:
        return "Unknown", "smtp_501", (
            "The server gave a syntax error in parameters (501) -- "
            "inconclusive.")
    if code == 503:
        return "Unknown", "smtp_503", (
            "The server gave a bad sequence of commands (503) -- "
            "inconclusive.")
    if 400 <= code < 500:
        return "Unknown", "smtp_4xx", (f"The mail server gave a temporary failure "
                                       f"({code}) -- inconclusive.")
    if 500 <= code < 600:
        return "Unknown", "smtp_5xx", (
            f"The mail server permanently refused the probe ({code}) "
            "-- inconclusive; this is not proof the mailbox does "
            "not exist.")
    return "Unknown", "smtp_other", f"The mail server gave an unexpected reply ({code})."


class SmtpProbe:
    """One SMTP handshake probe against one MX host.

    `socket_factory` is injectable for tests: it must return an
    object with connect / sendall / makefile / settimeout / close
    like a TCP socket. No message data is ever sent -- the probe
    stops after RCPT TO and sends QUIT.
    """

    def __init__(self, host, port=25, timeout=10, socket_factory=None,
                 use_starttls=False, ssl_context=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.socket_factory = socket_factory or self._default_socket
        self.use_starttls = use_starttls
        self.ssl_context = ssl_context

    def _default_socket(self):
        # IPv6-capable: resolve the host first and use the address
        # family the resolver returns (v1.0 always used AF_INET,
        # so an IPv6-only MX could never be probed).
        try:
            infos = socket.getaddrinfo(self.host, self.port,
                                       socket.AF_UNSPEC, socket.SOCK_STREAM)
        except (socket.gaierror, OSError):
            infos = []
        family = infos[0][0] if infos else socket.AF_INET
        return socket.socket(family, socket.SOCK_STREAM)

    def _read_reply(self, reader):
        """Read one (possibly multi-line) SMTP reply -> (code, text)."""
        lines = []
        code = None
        while True:
            raw = reader.readline()
            if not raw:
                break
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            lines.append(line)
            parsed, _msg = parse_smtp_reply(line)
            if parsed is not None:
                code = parsed
            if len(line) >= 4 and line[3] == " ":
                break
            # A bare 3-character reply ("220" / "250" alone) is a
            # complete reply: line[3] does not exist, so a bare
            # code must break here instead of indexing it (H1).
            if len(line) < 4 or line[3] != "-":
                break
        return code, " ".join(lines)

    def _maybe_starttls(self, sock, reader, host_label, result):
        """STARTTLS upgrade + RFC 3207 post-TLS EHLO.

        Returns (sock, reader, ok). ok is False only when the
        post-TLS EHLO *and* HELO both failed -- the caller then
        reports ehlo_failed. When the server does not answer 220
        to STARTTLS, or the TLS wrap fails, the plain connection
        is returned and the probe continues unencrypted, as
        before: TLS is never claimed unless negotiated.
        Called after either an EHLO or a HELO greeting (L1): a
        HELO reply that advertises STARTTLS must upgrade too."""
        self._send(sock, "STARTTLS")
        tls_code, tls_text = self._read_reply(reader)
        result["transcript"].append("S: " + tls_text)
        if tls_code != 220:
            return sock, reader, True
        try:
            context = self.ssl_context or ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=self.host)
            reader = sock.makefile("rb")
            result["tls"] = True
        except Exception as exc:
            result["tls"] = False
            result["transcript"].append(
                f"STARTTLS failed ({exc}); continuing plain")
            return sock, reader, True
        # RFC 3207: the server discards the pre-TLS SMTP state,
        # so EHLO must be re-issued on the TLS connection before
        # MAIL FROM. A MAIL FROM sent without it is answered 503
        # by most servers (H1) -- that is an EHLO failure, not a
        # TLS failure.
        self._send(sock, "EHLO " + host_label)
        code, text = self._read_reply(reader)
        result["transcript"].append("S: " + text)
        if code is None or code >= 400:
            self._send(sock, "HELO " + host_label)
            code, text = self._read_reply(reader)
            result["transcript"].append("S: " + text)
            if code is None or code >= 400:
                return sock, reader, False
        return sock, reader, True

    def _send(self, sock, command):
        sock.sendall((command + "\r\n").encode("ascii", "replace"))

    def probe(self, email, probe_sender):
        """Probe one address. Returns a dict with smtp_code, banner,
        accepted (bool|None), error and transcript (short)."""
        result = {"smtp_code": None, "banner": "", "accepted": None,
                  "error": "", "transcript": [], "tls": False}
        sock = None
        try:
            sock = self.socket_factory()
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            reader = sock.makefile("rb")
            code, banner = self._read_reply(reader)
            result["banner"] = banner
            result["transcript"].append("S: " + banner)
            if code is None or code >= 400:
                if code is not None:
                    # v2.0 L1: carry the greeting code, don't throw
                    # it away -- a 421 (transient, retry later) and
                    # a 554 (permanent, no SMTP service) must not
                    # read alike. Only a greeting with no numeric
                    # code at all stays the bare "bad_banner".
                    result["error"] = f"smtp_greeting_{code}"
                    result["smtp_code"] = code
                else:
                    result["error"] = "bad_banner"
                return result
            host_label = socket.getfqdn() if hasattr(socket, "getfqdn") else "localhost"
            self._send(sock, "EHLO " + host_label)
            code, text = self._read_reply(reader)
            result["transcript"].append("S: " + text)
            if code is None or code >= 400:
                self._send(sock, "HELO " + host_label)
                code, text = self._read_reply(reader)
                result["transcript"].append("S: " + text)
                if code is None or code >= 400:
                    result["error"] = "ehlo_failed"
                    return result
            # Optional STARTTLS upgrade, only when the server
            # advertises it -- after an EHLO greeting or a HELO
            # fallback greeting alike (L1).
            if self.use_starttls and "starttls" in text.lower():
                sock, reader, ok = self._maybe_starttls(
                    sock, reader, host_label, result)
                if not ok:
                    result["error"] = "ehlo_failed"
                    return result
            self._send(sock, f"MAIL FROM:<{probe_sender}>")
            code, text = self._read_reply(reader)
            result["transcript"].append("S: " + text)
            if code is None or code >= 400:
                result["error"] = "mail_from_rejected"
                result["smtp_code"] = code
                return result
            self._send(sock, f"RCPT TO:<{email}>")
            code, text = self._read_reply(reader)
            result["transcript"].append("S: " + text)
            result["smtp_code"] = code
            result["accepted"] = (code == 250)
            try:
                self._send(sock, "QUIT")
                self._read_reply(reader)
            except Exception:
                pass
            return result
        except (socket.timeout, TimeoutError):
            result["error"] = "timeout"
            return result
        except OSError as exc:
            result["error"] = f"connect_error: {exc}"
            return result
        except Exception as exc:  # never let a probe crash a bulk run
            result["error"] = f"probe_error: {exc}"
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def random_probe_local():
    """Random local part for catch-all probing (never a real user)."""
    alphabet = string.ascii_lowercase + string.digits
    return "evprobe-" + "".join(random.choice(alphabet) for _ in range(16))


def _flag_note(checks):
    """Human note for role / free flags, appended to a reason so
    the information is not silently lost when the probe does not
    return exactly 250 (M4)."""
    notes = []
    if checks.get("role"):
        notes.append("role account")
    if checks.get("free"):
        notes.append("free-mail provider")
    if not notes:
        return ""
    return " (" + "; ".join(notes) + ")"


# ------------------------------------------------------------------
# Verification engine (pure, unit-testable, no network by default)
# ------------------------------------------------------------------
class Verifier:
    """Verify one address end to end.

    Pass a DnsClient (or a fake with get_mx/get_txt) and a
    probe_factory(host) -> SmtpProbe (or a fake with probe()).
    With the defaults, real DNS + real SMTP are used.
    """

    def __init__(self, settings=None, dns_client=None, probe_factory=None):
        self.settings = dict(DEFAULT_SETTINGS)
        if settings:
            self.settings.update(settings)
        self.dns = dns_client
        self.probe_factory = probe_factory
        self._mx_cache = {}
        self._catchall_cache = {}
        # TXT results are cached per domain too (M3): a bulk run
        # of 1,000 addresses on one domain must not issue 2,000
        # redundant TXT queries. Same lifetime as the other
        # caches -- one Verifier instance, never persisted.
        self._txt_cache = {}
        # The DnsClient built from the settings, cached per
        # Verifier (L1): rebuilding it on every lookup threw away
        # _resolve_server()'s cache, so a hostname DNS server was
        # re-resolved on every query. Settings are fixed for the
        # life of a Verifier -- the shared single-verify Verifier
        # is rebuilt when they change -- so the cached client can
        # never go stale.
        self._dns_client_cache = None
        # Both caches are shared by bulk workers: guard them (M7).
        self._cache_lock = threading.Lock()

    def _int_setting(self, key, default):
        # Same narrow-except hole as coerce_setting() had (v1.8
        # M1 / I2): int(inf) raises OverflowError, not ValueError.
        # No user path can reach this with an uncoerced value once
        # load() coerces, but fall back instead of raising anyway.
        try:
            return int(self.settings.get(key, default))
        except (TypeError, ValueError, OverflowError):
            return default

    def _dns_client(self):
        if self.dns is not None:
            return self.dns
        if self._dns_client_cache is None:
            self._dns_client_cache = DnsClient(
                server=self.settings.get("dns_server", "8.8.8.8"),
                timeout=self.settings.get("dns_timeout", 5),
                retries=self.settings.get("dns_retries", 2),
                port=self._int_setting("dns_port", 53))
        return self._dns_client_cache

    def _probe(self, host, email):
        if self.probe_factory is not None:
            probe = self.probe_factory(host)
        else:
            probe = SmtpProbe(host,
                              port=self._int_setting("smtp_port", 25),
                              timeout=self._int_setting("smtp_timeout", 10),
                              use_starttls=bool(self.settings.get("use_starttls", False)))
        return probe.probe(email, self.settings.get("probe_sender", "verify@example.com"))

    def _txt_records(self, domain):
        """TXT records for a domain (or "_dmarc.<domain>"),
        cached per domain under a lock. Returns None when the
        lookup itself failed -- never [] (M2/M3). A failure is
        NOT cached (M1): caching None would make one transient
        timeout at the start of a bulk run report every later
        address on that domain as 'not checked', even after
        DNS recovers. Only a successful lookup is cached."""
        with self._cache_lock:
            if domain in self._txt_cache:
                return self._txt_cache[domain]
        dns = self._dns_client()
        try:
            records = dns.get_txt(domain) if hasattr(dns, "get_txt") else []
        except Exception:
            records = None
        if records is not None:
            with self._cache_lock:
                self._txt_cache[domain] = records
        return records

    def _mx_for(self, domain):
        """Return (hosts, null_mx, used_fallback) for a domain,
        cached under a lock."""
        with self._cache_lock:
            if domain in self._mx_cache:
                return self._mx_cache[domain]
        dns = self._dns_client()
        if hasattr(dns, "get_mx_info"):
            hosts, fallback, null_mx = dns.get_mx_info(domain)
        else:
            hosts, fallback = dns.get_mx(domain)
            null_mx = False
        result = (hosts, null_mx, fallback)
        with self._cache_lock:
            self._mx_cache[domain] = result
        return result

    def _catchall_state(self, domain, mx_host):
        """Three-state catch-all detection: "yes" (random address
        accepted with 250), "no" (rejected with 5xx) or "unknown"
        (4xx / error -- a greylisted probe proves nothing, M5).
        Cached per domain under a lock."""
        with self._cache_lock:
            if domain in self._catchall_cache:
                return self._catchall_cache[domain]
        if not self.settings.get("catch_all_probe", True):
            state = "no"
        else:
            probe_addr = random_probe_local() + "@" + domain
            outcome = self._probe(mx_host, probe_addr)
            code = outcome.get("smtp_code")
            if outcome.get("accepted") or code == 250:
                state = "yes"
            elif code is not None and 500 <= code < 600:
                state = "no"
            else:
                state = "unknown"
        with self._cache_lock:
            self._catchall_cache[domain] = state
        return state

    def _is_catchall(self, domain, mx_host):
        return self._catchall_state(domain, mx_host) == "yes"

    def verify(self, email):
        """Verify one address. Returns a result dict (never raises)."""
        started = time.monotonic()
        raw = email if isinstance(email, str) else ""
        addr = raw.strip()
        base = {
            "email": addr, "verdict": "Unknown", "reason_code": "unknown",
            "reason": "Not checked yet.", "smtp_code": None, "mx_host": "",
            "duration_ms": 0, "checks": {}, "checked_at": "", "tls": False,
        }

        def finish(verdict, code, reason, **extra):
            base["verdict"] = verdict
            base["reason_code"] = code
            base["reason"] = reason
            base.update(extra)
            base["duration_ms"] = int((time.monotonic() - started) * 1000)
            base["checked_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            return base

        # Validate the address exactly as typed: validate_syntax()
        # strips one trailing dot itself, so a pre-strip here
        # would let a double dot ("sara@example.com..") slip
        # through (M1). Only after syntax passes do we strip the
        # single valid FQDN dot and normalise the domain to
        # lower-case, keeping the local part as typed (L7).
        ok, code, reason = validate_syntax(addr)
        base["checks"]["syntax"] = ok
        if not ok:
            return finish("Invalid", "syntax_" + code, reason)
        if "@" in addr and addr.endswith("."):
            addr = addr[:-1]
        addr = normalise_email(addr)
        base["email"] = addr
        local, domain = addr.rsplit("@", 1)
        domain_l = domain.lower()
        base["checks"]["disposable"] = is_disposable(domain_l)
        base["checks"]["free"] = is_free_provider(domain_l)
        base["checks"]["role"] = is_role_account(addr)
        if base["checks"]["disposable"]:
            return finish("Disposable", "disposable_domain",
                          f"Domain {domain_l} is a known disposable / throwaway-mail domain.")
        try:
            mx_hosts, null_mx, mx_fallback = self._mx_for(domain_l)
        except DnsCnameExhausted:
            return finish("Unknown", "dns_cname",
                          f"CNAME chain for {domain_l} did not resolve "
                          "within 3 hops -- inconclusive.")
        except (socket.timeout, TimeoutError):
            return finish("Unknown", "dns_timeout",
                          f"DNS lookup timed out for {domain_l} -- inconclusive.")
        except (OSError, ValueError) as exc:
            return finish("Unknown", "dns_error",
                          f"DNS lookup failed for {domain_l} ({exc}) -- inconclusive.")
        base["checks"]["mx"] = bool(mx_hosts)
        base["checks"]["mx_fallback"] = mx_fallback
        if null_mx:
            return finish("Invalid", "no_mx_null",
                          f"Domain {domain_l} publishes a null MX (RFC 7505) -- "
                          "it accepts no mail.")
        if not mx_hosts:
            return finish("Invalid", "no_mx",
                          f"Domain {domain_l} has no MX record and no A/AAAA fallback -- "
                          "it cannot receive mail.")
        mx_host = mx_hosts[0]
        base["mx_host"] = mx_host
        if self.settings.get("check_spf_dmarc", True):
            txt = self._txt_records(domain_l)
            base["checks"]["spf"] = (None if txt is None
                                      else spf_dmarc_present(txt)[0])
            dmarc_txt = self._txt_records("_dmarc." + domain_l)
            base["checks"]["dmarc"] = (None if dmarc_txt is None
                                        else spf_dmarc_present(dmarc_txt)[1])
        outcome = self._probe(mx_host, addr)
        smtp_code = outcome.get("smtp_code")
        base["smtp_code"] = smtp_code
        base["tls"] = bool(outcome.get("tls", False))
        if outcome.get("error"):
            err = outcome["error"]
            if err == "timeout":
                return finish("Unknown", "smtp_timeout",
                              f"SMTP probe to {mx_host} timed out -- inconclusive."
                              + _flag_note(base["checks"]))
            if err.startswith("connect_error"):
                port = self._int_setting("smtp_port", 25)
                detail = err.split(":", 1)[1].strip() if ":" in err else err
                hint = (" If your network blocks outbound port 25, try "
                        "another SMTP port in Settings (e.g. 587 with "
                        "STARTTLS).") if port == 25 else ""
                return finish("Unknown", "smtp_unreachable",
                              f"Could not connect to {mx_host} ({detail}) -- "
                              f"inconclusive.{hint}" + _flag_note(base["checks"]))
            if err == "mail_from_rejected":
                return finish("Unknown", "smtp_mail_from_rejected",
                              f"The server rejected the probe sender (MAIL FROM) "
                              f"with {smtp_code} -- the probe cannot test the "
                              "recipient. Use a probe sender on a domain you own."
                              + _flag_note(base["checks"]))
            if err == "bad_banner":
                # v2.0 L1: a greeting with no numeric code at all --
                # the token stays out of the reason; the banner
                # text (if any) is kept in the stored result.
                banner = outcome.get("banner", "")
                detail = f" ({banner})" if banner else ""
                return finish("Unknown", "smtp_error",
                              f"The mail server at {mx_host} gave an unusable "
                              f"greeting{detail} -- inconclusive."
                              + _flag_note(base["checks"]),
                              banner=banner)
            if err.startswith("smtp_greeting_"):
                # v2.0 L1: a refused greeting says what the server
                # said -- a 4xx greeting is transient (re-check
                # later), a 5xx greeting is permanent (no SMTP
                # service at this host). The banner text is kept
                # in the stored result, so the detail dialog and
                # the CSV export show it.
                banner = outcome.get("banner", "")
                detail = f" ({banner})" if banner else f" ({smtp_code})"
                if smtp_code is not None and 400 <= smtp_code < 500:
                    return finish("Unknown", f"smtp_greeting_{smtp_code}",
                                  f"The mail server at {mx_host} temporarily "
                                  f"refused the connection at the greeting"
                                  f"{detail} -- it is temporarily unavailable, "
                                  "re-check the address later."
                                  + _flag_note(base["checks"]),
                                  banner=banner)
                return finish("Unknown", f"smtp_greeting_{smtp_code}",
                              f"The mail server at {mx_host} refused the "
                              f"connection at the greeting{detail} -- no SMTP "
                              "service at this host."
                              + _flag_note(base["checks"]),
                              banner=banner)
            return finish("Unknown", "smtp_error",
                          f"SMTP probe to {mx_host} failed ({err}) -- inconclusive."
                          + _flag_note(base["checks"]))
        hint, rcode, rreason = classify_smtp_code(smtp_code)
        if hint == "Valid":
            catchall_state = self._catchall_state(domain_l, mx_host)
            base["checks"]["catch_all"] = catchall_state
            if catchall_state == "yes":
                return finish("Risky", "catch_all",
                              f"The server accepts any address at {domain_l} (catch-all), "
                              "so acceptance does not prove this mailbox exists."
                              + _flag_note(base["checks"]))
            if catchall_state == "unknown":
                return finish("Risky", "catch_all_uncertain",
                              f"The catch-all probe for {domain_l} was inconclusive "
                              "(greylisted / temporary failure), so acceptance "
                              "does not prove this mailbox exists."
                              + _flag_note(base["checks"]))
            if base["checks"]["role"]:
                return finish("Role", "role_account",
                              f"Address accepted, but {local} is a role account "
                              "(shared inbox, not a person).")
            if base["checks"]["free"]:
                return finish("Free", "free_provider",
                              f"Address accepted. Domain {domain_l} is a free-mail provider.")
            return finish("Valid", rcode, rreason)
        if hint == "Invalid":
            return finish("Invalid", rcode, rreason + _flag_note(base["checks"]))
        # Temporary / unexpected replies stay honest: Unknown/Risky.
        return finish(hint, rcode, rreason + _flag_note(base["checks"]))


def domain_stats(results):
    """Return [(domain, count)] sorted by count desc, then domain."""
    counts = {}
    for item in results:
        email = item.get("email", "")
        _local, domain = split_email(email)
        if domain:
            # One trailing dot is the same domain (v1.6 L1).
            domain = _strip_single_trailing_dot(domain.lower())
            if not domain.strip("."):
                # A dot-only domain ("a@." / "a@..") is not a
                # domain at all (v1.8 L2): counting it would put
                # a phantom "" or "." row in Top domains, on the
                # dashboard and in the Lists address view.
                continue
            counts[domain] = counts.get(domain, 0) + 1
    return sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))


def tld_of(email_or_domain):
    """Return the TLD (last label) of an address or domain, or ''.

    A single trailing dot is the valid FQDN root dot (v1.6 L1),
    so "a@example.com." has TLD "com"; a double dot leaves a
    trailing dot behind and still yields ''."""
    domain = email_or_domain.strip().lower()
    if "@" in domain:
        domain = domain.rsplit("@", 1)[1]
    domain = _strip_single_trailing_dot(domain)
    if "." not in domain:
        return ""
    return domain.rsplit(".", 1)[1]


def filter_by_tld(emails, tld):
    """Return only addresses whose domain ends with the given TLD."""
    wanted = tld.strip().lower().strip(".")
    if not wanted:
        return list(emails)
    return [addr for addr in emails
            if tld_of(addr) == wanted]


def verdict_counts(results):
    counts = {v: 0 for v in VERDICTS}
    for item in results:
        verdict = item.get("verdict", "Unknown")
        counts[verdict] = counts.get(verdict, 0) + 1
    return counts


def results_to_csv_rows(results):
    """Return (header, rows) for formula-safe CSV export."""
    header = ["email", "verdict", "reason_code", "reason", "smtp_code",
              "tls", "mx_host", "duration_ms", "checked_at", "banner"]
    rows = []
    for item in results:
        rows.append([csv_safe(item.get("email", "")),
                     csv_safe(item.get("verdict", "")),
                     csv_safe(item.get("reason_code", "")),
                     csv_safe(item.get("reason", "")),
                     csv_safe("" if item.get("smtp_code") is None else item.get("smtp_code")),
                     csv_safe("yes" if item.get("tls") else "no"),
                     csv_safe(item.get("mx_host", "")),
                     csv_safe(item.get("duration_ms", "")),
                     csv_safe(item.get("checked_at", "")),
                     # v2.0 L1: the greeting banner, when the probe
                     # stored one (a refused greeting) -- blank for
                     # every other result, so old rows stay readable.
                     csv_safe(item.get("banner", ""))])
    return header, rows


def write_results_csv(results, path):
    header, rows = results_to_csv_rows(results)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)
    return len(rows)


# ------------------------------------------------------------------
# Bulk engine: threaded worker pool with pause / resume / stop
# ------------------------------------------------------------------
class BulkVerifier:
    """Verify a list of addresses on worker threads.

    Callbacks (all optional, called from worker threads -- the GUI
    marshals them back with after()): on_result(result),
    on_progress(done, total), on_done(summary dict).
    """

    def __init__(self, verifier, emails, on_result=None, on_progress=None,
                 on_done=None, concurrency=3, courtesy_delay=1.0):
        self.verifier = verifier
        unique, dupes = dedupe_emails(emails)
        self.emails = unique
        self.duplicates = dupes
        self.total = len(unique)
        self.on_result = on_result
        self.on_progress = on_progress
        self.on_done = on_done
        try:
            self.concurrency = max(1, min(10, int(concurrency)))
        except (TypeError, ValueError):
            self.concurrency = 3
        try:
            self.courtesy_delay = max(0.0, float(courtesy_delay))
        except (TypeError, ValueError):
            self.courtesy_delay = 1.0
        self._queue = collections.deque(unique)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._pause.set()  # set = running; cleared = paused
        self._done = 0
        self._results = []
        self._last_probe_by_domain = {}
        self._domain_locks = {}
        self._threads = []
        self._watcher_thread = None
        self.running = False

    def _domain_lock(self, domain):
        """One lock per domain, so probes to the same domain are
        serialised: the courtesy delay holds across workers and
        the catch-all probe really runs once per domain (M7)."""
        with self._lock:
            lock = self._domain_locks.get(domain)
            if lock is None:
                lock = threading.Lock()
                self._domain_locks[domain] = lock
            return lock

    def wait(self, timeout=None):
        """Wait for the watcher thread (used on close so in-flight
        results are not lost by an immediate save)."""
        thread = self._watcher_thread
        if thread is not None:
            thread.join(timeout=timeout)

    @property
    def done(self):
        with self._lock:
            return self._done

    @property
    def results(self):
        with self._lock:
            return list(self._results)

    def pause(self):
        self._pause.clear()

    def resume(self):
        self._pause.set()

    def stop(self):
        self._stop.set()
        self._pause.set()

    def start(self):
        if self.running:
            return False
        self.running = True
        for _ in range(self.concurrency):
            thread = threading.Thread(target=self._worker, daemon=True)
            thread.start()
            self._threads.append(thread)
        self._watcher_thread = threading.Thread(target=self._watcher, daemon=True)
        self._watcher_thread.start()
        return True

    def _next(self):
        with self._lock:
            if not self._queue:
                return None
            return self._queue.popleft()

    def _worker(self):
        while not self._stop.is_set():
            self._pause.wait()
            if self._stop.is_set():
                break
            email = self._next()
            if email is None:
                break
            _local, domain = split_email(email) or (None, None)
            domain_key = domain.lower() if domain else ""
            lock = self._domain_lock(domain_key) if domain_key else None
            if lock is not None:
                lock.acquire()
            try:
                if domain and self.courtesy_delay:
                    with self._lock:
                        last = self._last_probe_by_domain.get(domain_key, 0.0)
                    wait = self.courtesy_delay - (time.monotonic() - last)
                    if wait > 0:
                        # Interruptible wait (M4): a bare time.sleep
                        # let Stop / Pause during the delay run one
                        # more probe. Slice the wait so Stop ends it
                        # and Pause holds it; re-check both after
                        # the delay, before any probe runs.
                        end = time.monotonic() + wait
                        while time.monotonic() < end:
                            if self._stop.is_set():
                                break
                            if not self._pause.is_set():
                                self._pause.wait(timeout=0.05)
                                continue
                            if self._stop.wait(
                                    timeout=min(0.05, end - time.monotonic())):
                                break
                        if self._stop.is_set():
                            break
                        self._pause.wait()
                        if self._stop.is_set():
                            break
                try:
                    result = self.verifier.verify(email)
                except Exception as exc:  # a verifier bug must not kill the run
                    result = {"email": email, "verdict": "Unknown",
                              "reason_code": "verifier_error",
                              "reason": f"Verifier error: {exc}",
                              "smtp_code": None, "mx_host": "",
                              "duration_ms": 0, "checks": {},
                              "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
                if domain:
                    with self._lock:
                        self._last_probe_by_domain[domain_key] = time.monotonic()
            finally:
                if lock is not None:
                    lock.release()
            with self._lock:
                self._results.append(result)
                self._done += 1
                done = self._done
            if self.on_result:
                try:
                    self.on_result(result)
                except Exception:
                    pass
            if self.on_progress:
                try:
                    self.on_progress(done, self.total)
                except Exception:
                    pass

    def _watcher(self):
        for thread in self._threads:
            thread.join()
        self.running = False
        summary = {"total": self.total, "done": self.done,
                   "duplicates": self.duplicates,
                   "stopped": self._stop.is_set(),
                   "counts": verdict_counts(self._results)}
        if self.on_done:
            try:
                self.on_done(summary)
            except Exception:
                pass


# ------------------------------------------------------------------
# Data store (schema v1): atomic saves, rotating backups (keep 7)
# ------------------------------------------------------------------
class Store:
    def __init__(self, data_file=None):
        self.data_file = data_file or DATA_FILE
        self.load_warning = ""
        self.data = default_data()
        self.load()

    def _backup_dir(self):
        return os.path.join(os.path.dirname(self.data_file), "backups")

    def load(self):
        path = self.data_file
        if not os.path.exists(path):
            self.data = default_data()
            return
        try:
            with open(path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception as exc:
            bak = path + ".bak"
            if os.path.exists(bak):
                try:
                    with open(bak, encoding="utf-8") as fh:
                        raw = json.load(fh)
                    self.load_warning = (f"Data file was corrupt ({exc}); "
                                         "restored from .bak.")
                except Exception:
                    self.data = default_data()
                    self.load_warning = ("Data file and backup were both "
                                         "unreadable; started fresh.")
                    return
            else:
                self.data = default_data()
                self.load_warning = (f"Data file was unreadable ({exc}); "
                                     "started fresh.")
                return
        if not isinstance(raw, dict):
            self.data = default_data()
            self.load_warning = "Data file had an unexpected shape; started fresh."
            return
        try:
            validate_data_payload(raw)
        except ValueError as exc:
            self.data = default_data()
            self.load_warning = f"Data file had an unexpected shape ({exc}); started fresh."
            return
        data = default_data()
        data.update({k: v for k, v in raw.items() if k in data})
        settings = dict(DEFAULT_SETTINGS)
        warnings = []
        clamped = []
        truncated = []
        if isinstance(raw.get("settings"), dict):
            for key, value in raw["settings"].items():
                if key not in DEFAULT_SETTINGS:
                    continue
                coerced, valid, was_clamped = coerce_setting(key, value)
                settings[key] = coerced
                if not valid:
                    warnings.append(key)
                elif was_clamped:
                    # The stored value was changed, not just
                    # rejected (v1.6 L2): say so, naming the key
                    # and both values, like the invalid-value
                    # warning below -- and say *what* changed it
                    # (v1.9 L1). A range clamp and a truncation
                    # are different changes: _setting_change_kind()
                    # puts a value in "truncated" only when the
                    # int conversion changed it and no range
                    # clamp applied, so a value whose stored form
                    # is the range bound (61.5 -> 60.0,
                    # 9999.5 -> 120) is reported as a clamp,
                    # never as "truncated to whole numbers".
                    # (A non-finite float never crashes here:
                    # the helper checks finiteness before any
                    # int() call -- int(inf) raises OverflowError
                    # and int(nan) raises ValueError (v1.9 M1) --
                    # and coerce_setting() already clamped it.)
                    if _setting_change_kind(key, value, coerced) \
                            == "truncated":
                        truncated.append(f"{key} ({value} → {coerced})")
                    else:
                        clamped.append(f"{key} ({value} → {coerced})")
        data["settings"] = settings
        if not isinstance(data.get("lists"), list):
            data["lists"] = []
        else:
            kept_lists = []
            seen_ids = set()
            dropped_lists = 0
            for lst in data["lists"]:
                if not isinstance(lst, dict):
                    # Mirror the non-dict results warning (L11): a
                    # silently dropped list is data loss the user
                    # should hear about.
                    dropped_lists += 1
                    continue
                # "emails" must be a list (M7): a hand-edited or
                # restored file with "emails": "abc" would
                # otherwise iterate into ['a', 'b', 'c'].
                emails = lst.get("emails", [])
                if not isinstance(emails, list):
                    warnings.append(
                        "list '{}' had a non-list 'emails' value; "
                        "its addresses were dropped".format(
                            lst.get("name", "")))
                    emails = []
                list_id = lst.get("id") or uuid.uuid4().hex[:12]
                if list_id in seen_ids:
                    # List ids are Treeview item ids: two lists
                    # sharing one raise TclError and kill the
                    # Lists refresh (M7). Regenerate the second.
                    list_id = uuid.uuid4().hex[:12]
                    warnings.append("duplicate list id regenerated")
                seen_ids.add(list_id)
                kept_lists.append({
                    "id": list_id,
                    "name": lst.get("name", ""),
                    "emails": [e for e in emails
                               if isinstance(e, str)],
                    "created": lst.get("created", ""),
                    "duplicates_removed": lst.get("duplicates_removed", 0),
                    "last_verified": lst.get("last_verified", ""),
                    "last_counts": lst.get("last_counts", {})
                    if isinstance(lst.get("last_counts"), dict) else {},
                })
            if dropped_lists:
                warnings.append(f"{dropped_lists} non-dict list(s) dropped")
            data["lists"] = kept_lists
        if not isinstance(data.get("results"), list):
            data["results"] = []
        else:
            kept = [r for r in data["results"] if isinstance(r, dict)]
            dropped = len(data["results"]) - len(kept)
            if dropped:
                warnings.append(f"{dropped} non-dict result(s) dropped")
            data["results"] = kept
        if warnings:
            note = "Some stored values were invalid and were reset to defaults: " + ", ".join(warnings) + "."
            self.load_warning = (self.load_warning + " " + note).strip()
        if clamped:
            note = ("Some stored values were out of range and were clamped: "
                    + ", ".join(clamped) + ".")
            self.load_warning = (self.load_warning + " " + note).strip()
        if truncated:
            note = ("Some stored values had fractional parts and were "
                    "truncated to whole numbers: "
                    + ", ".join(truncated) + ".")
            self.load_warning = (self.load_warning + " " + note).strip()
        self.data = data

    def save(self):
        path = self.data_file
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        if os.path.exists(path):
            try:
                shutil.copyfile(path, path + ".bak")
            except OSError:
                pass
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".ev-save-",
                                        suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def backup(self):
        """Write a timestamped backup into backups/; keep newest 7."""
        directory = self._backup_dir()
        os.makedirs(directory, exist_ok=True)
        stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        name = f"emailverifier-backup-{stamp}.json"
        dest = os.path.join(directory, name)
        # Same-second backups would overwrite each other (rapid
        # successive backups, or a test loop); suffix until unique.
        counter = 2
        while os.path.exists(dest):
            name = f"emailverifier-backup-{stamp}-{counter}.json"
            dest = os.path.join(directory, name)
            counter += 1
        self.save()
        shutil.copyfile(self.data_file, dest)
        self._prune_backups()
        return dest

    def _prune_backups(self):
        directory = self._backup_dir()
        try:
            names = [f for f in os.listdir(directory)
                     if f.startswith("emailverifier-backup-")
                     and f.endswith(".json")]
        except OSError:
            return
        # Prune by modification time, not bare filename (L9):
        # a suffixed same-second backup ("..._120000-2.json")
        # sorts *before* the unsuffixed one ("-" < "."), so
        # filename order is not chronological in that case.
        def _key(name):
            try:
                return (os.path.getmtime(os.path.join(directory, name)),
                        name)
            except OSError:
                return (0.0, name)

        for old in sorted(names, key=_key)[:-7]:
            try:
                os.unlink(os.path.join(directory, old))
            except OSError:
                pass

    def restore(self, backup_path):
        """Restore from a backup file, keeping a safety copy first.

        The backup is validated (JSON + data shape + settings)
        BEFORE the current data file is overwritten, so a corrupt
        backup can never wipe good data and report success (M11).
        Settings are validated too (v1.8 M1): a backup carrying
        a non-finite number used to pass the shape check, then
        raise OverflowError from load() only after the good file
        had already been overwritten. Clamped values are usable
        and still restore; only values load() would refuse --
        invalid ones, named in the error -- refuse the restore.
        A non-finite float is refused as well (v1.9 M1), even
        though load() would clamp it: restore is strict where
        load is lenient, so a backup carrying a value the app
        calls unusable must never overwrite good data."""
        with open(backup_path, encoding="utf-8") as fh:
            raw = json.load(fh)
        validate_data_payload(raw)
        if isinstance(raw.get("settings"), dict):
            # A non-finite float is "valid" to coerce_setting()
            # -- it clamps to a range bound -- but a backup
            # carrying one is refused anyway (v1.9 M1): the
            # value is not usable as written, and restore must
            # not overwrite good data with it. This mirrors the
            # v1.8 M1 refusal for non-finite int settings, which
            # coerce_setting() already reports invalid.
            invalid = [key for key, value in raw["settings"].items()
                       if key in DEFAULT_SETTINGS
                       and (not coerce_setting(key, value)[1]
                            or (isinstance(value, float)
                                and not math.isfinite(value)))]
            if invalid:
                raise ValueError(
                    "backup has invalid settings: " + ", ".join(invalid))
        safety = self.data_file + ".safety-{}".format(datetime.now().strftime(
            "%Y%m%d-%H%M%S"))
        # Suffix until unique, exactly as backup() does (L2): two
        # restores in the same second used to return the same safety
        # path, so the second overwrote the first safety copy.
        counter = 2
        while os.path.exists(safety):
            safety = self.data_file + ".safety-{}-{}".format(
                datetime.now().strftime("%Y%m%d-%H%M%S"), counter)
            counter += 1
        if os.path.exists(self.data_file):
            shutil.copyfile(self.data_file, safety)
        shutil.copyfile(backup_path, self.data_file)
        self.load()
        return safety


def new_list(name, emails):
    unique, dupes = dedupe_emails(emails)
    return {"id": uuid.uuid4().hex[:12], "name": name,
            "emails": unique, "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "duplicates_removed": dupes, "last_verified": "",
            "last_counts": {}}


# ------------------------------------------------------------------
# GUI (Tkinter). The engine above is fully usable without it.
# ------------------------------------------------------------------
if tk is not None:
    class App(tk.Tk):
        def __init__(self, store=None):
            super().__init__()
            self.store = store or Store()
            self.settings = self.store.data["settings"]
            self._theme = self.settings.get("theme", "Light")
            if self._theme not in THEMES:
                self._theme = "Light"
            self.title(f"EmailVerifier Pro v{APP_VERSION} - Tetra Technology")
            self.geometry("980x640")
            self.minsize(860, 540)
            self.bulk = None
            self._bulk_running = False
            self._bulk_list_id = None
            self._bulk_skipped = 0
            self._single_thread = None
            self._single_cancelled = False
            # A single probe's finished result, stashed by its
            # worker so _on_close() can merge it (M2): a result
            # whose _on_single_done callback was discarded on
            # close would otherwise be lost even though its probe
            # had completed, the same loss v1.3 M6 fixed for bulk.
            self._single_pending_result = None
            # Set on close, before the window is destroyed: any
            # worker-thread callback that fires afterwards must
            # discard its result instead of touching dead widgets
            # (M6). A plain flag is safe to read from any thread;
            # widget calls from workers are not.
            self._closed = False
            # Single verifies share one Verifier for the app session
            # (M3): a fresh Verifier per address re-probed catch-all
            # (and re-queried MX/TXT) for every address on the same
            # domain, so the README's "once per domain" was only
            # true for bulk runs. Rebuilt when the settings change.
            self._single_verifier = None
            self._single_verifier_key = None
            # Results already appended to the store, by id (M6):
            # _on_bulk_result and the close-time merge both append,
            # and a queued callback must never duplicate a result
            # the merge already saved.
            self._appended_result_ids = set()
            # Open dialogs, so a theme toggle can re-theme them (L6).
            self._open_dialogs = []
            self._tree_sort = {}
            self._tree_headings = {}
            self._lists_empty_label = None
            self._results_empty_label = None
            self._search_var = None
            self._result_filter = None
            self._build_menu()
            self.nb = ttk.Notebook(self)
            self.nb.pack(fill="both", expand=True, padx=6, pady=6)
            self.tab_dash = ttk.Frame(self.nb)
            self.tab_verify = ttk.Frame(self.nb)
            self.tab_lists = ttk.Frame(self.nb)
            self.tab_results = ttk.Frame(self.nb)
            self.tab_settings = ttk.Frame(self.nb)
            for frame, label in ((self.tab_dash, "Dashboard"),
                                 (self.tab_verify, "Verify"),
                                 (self.tab_lists, "Lists"),
                                 (self.tab_results, "Results"),
                                 (self.tab_settings, "Settings")):
                self.nb.add(frame, text=label)
            self._build_dashboard()
            self._build_verify()
            self._build_lists()
            self._build_results()
            self._build_settings()
            self._apply_theme()
            self.bind("<Control-Key-1>", lambda e: self.nb.select(0))
            self.bind("<Control-Key-2>", lambda e: self.nb.select(1))
            self.bind("<Control-Key-3>", lambda e: self.nb.select(2))
            self.bind("<Control-Key-4>", lambda e: self.nb.select(3))
            self.bind("<Control-Key-5>", lambda e: self.nb.select(4))
            self.bind("<F5>", lambda e: self.refresh_all())
            self.bind("<Control-t>", lambda e: self._toggle_theme())
            self.bind("<Control-T>", lambda e: self._toggle_theme())
            self.protocol("WM_DELETE_WINDOW", self._on_close)
            self.refresh_all()
            if self.store.load_warning:
                messagebox.showwarning("Data file", self.store.load_warning)

        # -- generic helpers -------------------------------------------------
        def _theme_colours(self):
            return THEMES[self._theme]

        def _apply_theme(self):
            pal = THEMES[self._theme]
            self.configure(bg=pal["bg"])
            style = ttk.Style(self)
            try:
                style.theme_use("clam")
            except Exception:
                pass
            style.configure("TNotebook", background=pal["bg"], borderwidth=0)
            style.configure("TNotebook.Tab", background=pal["surface_muted"],
                            foreground=pal["text"], padding=(10, 6))
            style.map("TNotebook.Tab",
                      background=[("selected", pal["surface"])])
            style.configure("TFrame", background=pal["bg"])
            style.configure("TLabelframe", background=pal["bg"],
                            foreground=pal["text"])
            style.configure("TLabelframe.Label", background=pal["bg"],
                            foreground=pal["text"])
            style.configure("TLabel", background=pal["bg"],
                            foreground=pal["text"])
            style.configure("TButton", background=pal["surface_muted"],
                            foreground=pal["text"])
            style.configure("TCheckbutton", background=pal["bg"],
                            foreground=pal["text"])
            style.configure("TCombobox", fieldbackground=pal["input_bg"],
                            foreground=pal["input_text"],
                            background=pal["surface_muted"],
                            arrowcolor=pal["text"])
            style.map("TCombobox",
                      fieldbackground=[("readonly", pal["input_bg"])],
                      foreground=[("readonly", pal["input_text"])],
                      background=[("readonly", pal["surface_muted"])])
            style.configure("TEntry", fieldbackground=pal["input_bg"],
                            foreground=pal["input_text"])
            style.configure("Treeview", background=pal["tree_bg"],
                            foreground=pal["tree_text"],
                            fieldbackground=pal["tree_bg"],
                            rowheight=22)
            style.configure("Treeview.Heading", background=pal["surface_muted"],
                            foreground=pal["text"])
            style.map("Treeview",
                      background=[("selected", pal["tree_sel_bg"])],
                      foreground=[("selected", pal["tree_sel_text"])])
            # Per-verdict row colours, dark-safe (M12).
            colours = VERDICT_COLOURS if self._theme == "Light" else VERDICT_COLOURS_DARK
            if hasattr(self, "result_tree"):
                for verdict, colour in colours.items():
                    self.result_tree.tag_configure(verdict, foreground=colour)
            # Keep the Settings theme picker in sync (L2).
            if hasattr(self, "_theme_var"):
                try:
                    self._theme_var.set(self._theme)
                except Exception:
                    pass
            if hasattr(self, "_settings_canvas"):
                self._settings_canvas.configure(bg=pal["bg"])
            for widget in (getattr(self, "dash_stats_text", None),
                           getattr(self, "verify_detail", None)):
                if widget is not None:
                    widget.configure(bg=pal["surface"], fg=pal["text"],
                                     insertbackground=pal["text"])
            # Re-theme open dialogs (L6): drop destroyed ones,
            # re-colour the rest. The native menu bar stays light
            # -- a Tk limitation, not chased.
            alive = []
            for dlg in getattr(self, "_open_dialogs", []):
                try:
                    exists = dlg.winfo_exists()
                except Exception:
                    exists = False
                if not exists:
                    continue
                alive.append(dlg)
                try:
                    dlg.configure(bg=pal["bg"])
                except Exception:
                    pass
                self._retheme_dialog_text(dlg, pal)
            self._open_dialogs = alive
            self._refresh_dashboard_text()

        def _themed_text(self, parent, **kwargs):
            """A tk.Text in the current theme (dialogs, L3)."""
            pal = THEMES[self._theme]
            return tk.Text(parent, bg=pal["surface"], fg=pal["text"],
                           insertbackground=pal["text"], **kwargs)

        def _register_dialog(self, dlg):
            """Track an open dialog so _apply_theme can re-theme it
            (L6): dialogs were themed once at creation, so a theme
            toggle afterwards left an open dialog in the old
            palette. Native messageboxes are not tracked -- they
            are not Tk widgets we can re-theme."""
            self._open_dialogs.append(dlg)

            def _forget(event, dialog=dlg):
                if event.widget is dialog \
                        and dialog in self._open_dialogs:
                    self._open_dialogs.remove(dialog)

            dlg.bind("<Destroy>", _forget, add="+")

        def _retheme_dialog_text(self, widget, pal):
            """Re-colour every tk.Text under a dialog (L6). ttk
            widgets follow the style configuration automatically;
            plain Text widgets keep the colours they were created
            with unless re-configured here."""
            for child in widget.winfo_children():
                if isinstance(child, tk.Text):
                    try:
                        child.configure(bg=pal["surface"], fg=pal["text"],
                                        insertbackground=pal["text"])
                    except Exception:
                        pass
                self._retheme_dialog_text(child, pal)

        def _toggle_theme(self):
            self._theme = "Dark" if self._theme == "Light" else "Light"
            self.settings["theme"] = self._theme
            try:
                self.store.save()
            except OSError:
                # A read-only data file or full disk must not
                # raise inside a Tk callback (L11): the theme
                # change still applies in memory.
                pass
            self._apply_theme()

        def _build_menu(self):
            menubar = tk.Menu(self)
            file_menu = tk.Menu(menubar, tearoff=0)
            file_menu.add_command(label="Export results CSV...",
                                  command=self._export_results)
            file_menu.add_command(label="Backup data...",
                                  command=self._backup_data)
            file_menu.add_command(label="Restore data...",
                                  command=self._restore_data)
            file_menu.add_separator()
            file_menu.add_command(label="Exit", command=self._on_close)
            menubar.add_cascade(label="File", menu=file_menu)
            view_menu = tk.Menu(menubar, tearoff=0)
            view_menu.add_command(label="Toggle theme (Ctrl+T)",
                                  command=self._toggle_theme)
            view_menu.add_command(label="Refresh (F5)",
                                  command=self.refresh_all)
            menubar.add_cascade(label="View", menu=view_menu)
            help_menu = tk.Menu(menubar, tearoff=0)
            help_menu.add_command(label="About EmailVerifier Pro",
                                  command=self._show_about)
            help_menu.add_command(label="Responsible use",
                                  command=self._show_responsible_use)
            menubar.add_cascade(label="Help", menu=help_menu)
            self.config(menu=menubar)

        def _make_tree(self, parent, columns):
            """columns: (key, heading, width, anchor, sortable)."""
            frame = ttk.Frame(parent)
            tree = ttk.Treeview(frame, columns=[c[0] for c in columns],
                                show="headings", selectmode="extended")
            vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
            hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
            tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
            headings = self._tree_headings.setdefault(id(tree), {})
            for key, heading, width, anchor, sortable in columns:
                headings[key] = heading
                # Passing command=None to heading() raises TclError;
                # only pass a command for sortable columns.
                if sortable:
                    tree.heading(key, text=heading, anchor=anchor,
                                 command=lambda k=key: self._sort_tree(tree, k))
                else:
                    tree.heading(key, text=heading, anchor=anchor)
                tree.column(key, width=width, anchor=anchor, stretch=True)
            tree.grid(row=0, column=0, sticky="nsew")
            vsb.grid(row=0, column=1, sticky="ns")
            hsb.grid(row=1, column=0, sticky="ew")
            frame.rowconfigure(0, weight=1)
            frame.columnconfigure(0, weight=1)
            return frame, tree

        def _sort_tree(self, tree, key):
            """Sort by a column; clicking the same heading again
            reverses. The sort survives refreshes (L4)."""
            prev_key, prev_rev = self._tree_sort.get(id(tree), (None, False))
            reverse = (not prev_rev) if prev_key == key else False
            self._tree_sort[id(tree)] = (key, reverse)
            self._apply_tree_sort(tree, key, reverse)

        def _apply_tree_sort(self, tree, key, reverse):
            """Stable sort by a column; equal keys keep row order
            (ascending) and update the heading arrow.

            The sort key is per cell (M8): numerics sort
            numerically and blanks sort last, in both
            directions. A whole-column float() try/except made
            one blank cell force the whole SMTP / ms column to
            sort lexicographically ("250" before "50"-style
            values)."""
            def _key(pair):
                value = pair[0]
                try:
                    return (0, float(value), "")
                except (ValueError, TypeError):
                    return (1, 0.0, str(value).lower())

            rows = [(tree.set(item, key), item) for item in tree.get_children("")]
            rows.sort(key=_key, reverse=reverse)
            # Blanks (rank 1) sort first when reversed; keep
            # them last in both directions, stably.
            blanks = [row for row in rows if _key(row)[0] == 1 and not row[0].strip()]
            if blanks:
                rows = [row for row in rows if row not in blanks] + blanks
            for index, (_value, item) in enumerate(rows):
                tree.move(item, "", index)
            headings = self._tree_headings.get(id(tree), {})
            for col_key, label in headings.items():
                arrow = ""
                if col_key == key:
                    arrow = " \u25bc" if reverse else " \u25b2"
                tree.heading(col_key, text=label + arrow)

        def _reapply_tree_sort(self, tree):
            state = self._tree_sort.get(id(tree))
            if state is not None:
                self._apply_tree_sort(tree, state[0], state[1])

        def _empty_label(self, parent, text):
            label = ttk.Label(parent, text=text, wraplength=700,
                              justify="left")
            label.pack(fill="x", padx=8, pady=4)
            return label

        def _set_empty_visible(self, label, visible):
            """Hide an empty-state label once its table has rows (L6)."""
            if label is None:
                return
            if visible:
                if not label.winfo_ismapped():
                    label.pack(fill="x", padx=8, pady=4)
            else:
                label.pack_forget()

        # -- Dashboard -------------------------------------------------------
        def _build_dashboard(self):
            frame = self.tab_dash
            ttk.Label(frame, text="EmailVerifier Pro",
                      font=("", 16, "bold")).pack(anchor="w", padx=8, pady=(8, 0))
            ttk.Label(frame, text="Verify lists before you mail them. "
                      "No email is ever sent by this app.",
                      wraplength=700).pack(anchor="w", padx=8)
            self.dash_total_label = ttk.Label(frame, text="")
            self.dash_total_label.pack(anchor="w", padx=8, pady=(6, 0))
            self.dash_stats_text = tk.Text(frame, height=12, wrap="word",
                                           state="disabled")
            self.dash_stats_text.pack(fill="both", expand=True, padx=8, pady=6)
            btns = ttk.Frame(frame)
            btns.pack(fill="x", padx=8, pady=4)
            ttk.Button(btns, text="Verify a single address",
                      command=lambda: self.nb.select(1)).pack(side="left", padx=2)
            ttk.Button(btns, text="Import a list",
                      command=lambda: self.nb.select(2)).pack(side="left", padx=2)
            ttk.Button(btns, text="Backup data",
                      command=self._backup_data).pack(side="left", padx=2)
            ttk.Button(btns, text="Refresh (F5)",
                      command=self.refresh_all).pack(side="left", padx=2)
            self.dash_checklist = ttk.Label(frame, text="", wraplength=800,
                                            justify="left")
            self.dash_checklist.pack(anchor="w", padx=8, pady=4)

        def _refresh_dashboard_text(self):
            if not hasattr(self, "dash_stats_text"):
                return
            results = self.store.data.get("results", [])
            counts = verdict_counts(results)
            lists = self.store.data.get("lists", [])
            total_lists = sum(len(lst.get("emails", [])) for lst in lists)
            self.dash_total_label.config(
                text=(f"Results stored: {len(results)}   |   Addresses in lists: "
                      f"{total_lists}   |   Lists: {len(lists)}"))
            lines = []
            if not results:
                lines.append("No verifications yet. Import a list on the "
                             "Lists tab, or verify one address on the Verify tab.")
            else:
                # A compact per-verdict breakdown: count plus a
                # text bar scaled to the largest verdict (no
                # chart library, plain text in the stats box).
                top_count = max((counts.get(v, 0) for v in VERDICTS),
                                default=0)
                for verdict in VERDICTS:
                    count = counts.get(verdict, 0)
                    bar = ""
                    if count and top_count:
                        bar = " " + "\u2588" * max(
                            1, int(count / top_count * 20))
                    lines.append(f"{verdict + ':':<11} {count}{bar}")
                top = domain_stats(results)[:5]
                if top:
                    lines.append("")
                    lines.append("Top domains: " + ", ".join(
                        f"{pair[0]} ({pair[1]})" for pair in top))
                unknown = counts.get("Unknown", 0)
                if unknown:
                    lines.append("")
                    lines.append(f"{unknown} Unknown: the probe was inconclusive "
                                 "(server unreachable, greylisted or blocking "
                                 "probes). Unknown is not a guess -- re-check "
                                 "later or treat the address as unproven.")
            widget = self.dash_stats_text
            # Verdict-coloured bars (L7): each bar takes its
            # verdict's colour in both themes, via Text tags --
            # the bars used to render as identical white blocks
            # in Dark mode, encoding magnitude only.
            colours = VERDICT_COLOURS if self._theme == "Light" \
                else VERDICT_COLOURS_DARK
            for verdict, colour in colours.items():
                widget.tag_configure(verdict, foreground=colour)
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            for index, line in enumerate(lines):
                if index:
                    widget.insert("end", "\n")
                bar = None
                for verdict in VERDICTS:
                    label = f"{verdict + ':':<11} {counts.get(verdict, 0)}"
                    if line.startswith(label) and len(line) > len(label):
                        bar = (line[len(label):], verdict)
                        line = label
                        break
                widget.insert("end", line)
                if bar:
                    widget.insert("end", bar[0], bar[1])
            widget.configure(state="disabled")
            checklist = []
            checklist.append("First-run checklist:")
            checklist.append("  [x] App started")
            checklist.append("  [x] Probe sender set: {}".format(self.settings.get("probe_sender", ""))
                              if self.settings.get("probe_sender")
                              and self.settings["probe_sender"] != "verify@example.com"
                              else "  [ ] Set your probe sender in Settings "
                                    "(use an address on a domain you own)")
            checklist.append("  [x] A list imported" if lists
                              else "  [ ] Import a list (Lists tab) -- "
                                    "sample-emails.csv is included to try")
            self.dash_checklist.config(text="\n".join(checklist))

        # -- Verify tab ------------------------------------------------------
        def _build_verify(self):
            frame = self.tab_verify
            top = ttk.Frame(frame)
            top.pack(fill="x", padx=8, pady=8)
            ttk.Label(top, text="Email address:").pack(side="left")
            self.verify_entry = ttk.Entry(top, width=46)
            self.verify_entry.pack(side="left", padx=6, fill="x", expand=True)
            self.verify_entry.bind("<Return>", lambda e: self._verify_single())
            self.verify_btn = ttk.Button(top, text="Verify", command=self._verify_single)
            self.verify_btn.pack(side="left")
            self.verify_cancel_btn = ttk.Button(top, text="Cancel",
                                                command=self._cancel_single_verify,
                                                state="disabled")
            self.verify_cancel_btn.pack(side="left", padx=4)
            ttk.Button(top, text="Clear", command=self._clear_verify).pack(side="left", padx=4)
            hint = ttk.Label(frame, text="One probe: syntax, MX/DNS, then a "
                             "polite SMTP handshake (HELO, MAIL FROM, RCPT TO, "
                             "QUIT). Nothing is sent.",
                             wraplength=800, justify="left")
            hint.pack(anchor="w", padx=8)
            self.verify_result_label = ttk.Label(frame, text="No verification yet.",
                                                 font=("", 12, "bold"))
            self.verify_result_label.pack(anchor="w", padx=8, pady=6)
            self.verify_detail = tk.Text(frame, height=18, wrap="word",
                                         state="disabled")
            self.verify_detail.pack(fill="both", expand=True, padx=8, pady=4)

        def _verify_single(self):
            addr = self.verify_entry.get().strip()
            if not addr:
                messagebox.showinfo("Verify", "Type an email address first.")
                return
            if self._single_thread is not None and self._single_thread.is_alive():
                # The Verify button is disabled while a probe runs,
                # but Enter in the entry still reaches here (L12):
                # say so instead of silently ignoring the click.
                self.verify_result_label.config(
                    text="Already checking — press Cancel to stop.")
                return
            # Threaded: the window no longer freezes for the whole
            # probe (M3). Cancel abandons the result, it does not
            # kill the socket -- the probe finishes in the
            # background and its result is discarded.
            self._single_cancelled = False
            self._single_pending_result = None
            self.verify_btn.config(state="disabled")
            self.verify_cancel_btn.config(state="normal")
            self.verify_result_label.config(text=f"Checking {addr} ...")
            self.update_idletasks()
            thread = threading.Thread(target=self._verify_single_worker,
                                      args=(addr,), daemon=True)
            self._single_thread = thread
            thread.start()

        def _get_single_verifier(self):
            """The single-verify Verifier, shared across verifies in
            this app session (M3). The cache key is the Verifier
            class plus the current settings: a settings change (or
            a patched Verifier class in tests) rebuilds it, so a
            stale cache can never verify with old settings. The
            cache is never persisted -- one app session only."""
            key = (Verifier, tuple(sorted(
                (k, repr(v)) for k, v in self.settings.items())))
            if self._single_verifier is None \
                    or self._single_verifier_key != key:
                self._single_verifier = Verifier(settings=self.settings)
                self._single_verifier_key = key
            return self._single_verifier

        def _append_result(self, item):
            """Append one result to the store, exactly once (M6).
            Returns True when appended, False when this exact
            result object was already appended -- by _on_bulk_result
            or by the close-time merge."""
            if id(item) in self._appended_result_ids:
                return False
            self._appended_result_ids.add(id(item))
            self.store.data["results"].append(item)
            return True

        def _verify_single_worker(self, addr):
            verifier = self._get_single_verifier()
            result = verifier.verify(addr)
            # DNS note from the result's own checks -- no second
            # round of DNS lookups just for display (M3). SPF/DMARC
            # are shown in the detail dialog too (I4).
            checks = result.get("checks", {})

            def _yn(value):
                if value is True:
                    return "present"
                if value is False:
                    return "not found"
                return "not checked"

            result["dns_note"] = (
                "\nDNS: MX {} ({}); SPF {}; DMARC {}; TLS {}".format(
                    result.get("mx_host") or "(none)",
                    "A/AAAA fallback" if checks.get("mx_fallback") else "MX",
                    _yn(checks.get("spf")), _yn(checks.get("dmarc")),
                    "yes" if result.get("tls") else "no"))
            # Stash the finished result before deciding what to do
            # with it (M2). The flags are read once, so a cancel
            # or close landing in this instant cannot leave a
            # cancelled result stashed and a finished result
            # unmarshalled at the same time. If the window was
            # closed while the probe ran, the result is stashed
            # here and merged by _on_close() -- never marshalled
            # onto a destroyed window (M6). A user-cancelled
            # probe is never stashed: its result is discarded,
            # as before.
            cancelled = self._single_cancelled
            closed = self._closed
            if not cancelled:
                self._single_pending_result = result
            if cancelled or closed:
                return
            self.after(0, self._on_single_done, result)

        def _on_single_done(self, result):
            # A callback queued before close can still fire after
            # the window is destroyed: discard it (M6).
            if self._closed:
                return
            try:
                if not self.winfo_exists():
                    return
            except Exception:
                return
            self.verify_btn.config(state="normal")
            self.verify_cancel_btn.config(state="disabled")
            if self._single_cancelled:
                return
            self._append_result(result)
            # The result is saved now: the close-time merge must
            # not see a stale stash for it (M2).
            self._single_pending_result = None
            try:
                self.store.save()
            except OSError as exc:
                messagebox.showwarning("Save", f"Could not save results: {exc}")
            self._show_verify_result(result)
            self.refresh_all()

        def _cancel_single_verify(self):
            self._single_cancelled = True
            # A cancelled probe's result is discarded, so no
            # stash from it may survive to be merged on close (M2).
            self._single_pending_result = None
            self.verify_btn.config(state="normal")
            self.verify_cancel_btn.config(state="disabled")
            self.verify_result_label.config(
                text="Verification cancelled -- the background probe may "
                     "still finish; its result is discarded.")

        def _show_verify_result(self, result):
            pal = THEMES[self._theme]
            colours = VERDICT_COLOURS if self._theme == "Light" else VERDICT_COLOURS_DARK
            colour = colours.get(result["verdict"], pal["text"])
            self.verify_result_label.config(
                text="{}  --  {}".format(result["email"], result["verdict"]),
                foreground=colour)
            lines = [
                "Verdict: {}".format(result["verdict"]),
                "Reason: {}".format(result["reason"]),
                "Reason code: {}".format(result["reason_code"]),
                "SMTP code: %s" % (result["smtp_code"] if result["smtp_code"] is not None else "-"),
                # v2.0 L1: show the greeting banner when the probe
                # stored one (a refused greeting).
                *(["Greeting: {}".format(result["banner"])]
                  if result.get("banner") else []),
                "TLS: {}".format("yes (STARTTLS negotiated)" if result.get("tls") else "no"),
                "MX host: %s" % (result["mx_host"] or "-"),
                "Duration: {} ms".format(result["duration_ms"]),
                "Checked at: {}".format(result["checked_at"]),
                "",
                "Checks: " + ", ".join(f"{k}={v}"
                                       for k, v in result.get("checks", {}).items()),
            ]
            if result.get("dns_note"):
                lines.append(result["dns_note"])
            widget = self.verify_detail
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.insert("1.0", "\n".join(lines))
            widget.configure(state="disabled")

        def _clear_verify(self):
            self.verify_entry.delete(0, "end")
            self.verify_result_label.config(text="No verification yet.")
            widget = self.verify_detail
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.configure(state="disabled")

        # -- Lists tab -------------------------------------------------------
        def _build_lists(self):
            frame = self.tab_lists
            toolbar = ttk.Frame(frame)
            toolbar.pack(fill="x", padx=8, pady=6)
            ttk.Button(toolbar, text="Import TXT/CSV...",
                       command=self._import_list).pack(side="left", padx=2)
            ttk.Button(toolbar, text="Verify this list",
                       command=self._verify_selected_list).pack(side="left", padx=2)
            ttk.Button(toolbar, text="Delete list",
                       command=self._delete_list).pack(side="left", padx=2)
            self.list_search_var = tk.StringVar()
            self.list_search_var.trace_add("write", lambda *a: self._refresh_lists())
            ttk.Label(toolbar, text="Search:").pack(side="left", padx=(12, 2))
            search = ttk.Entry(toolbar, textvariable=self.list_search_var, width=24)
            search.pack(side="left")
            ttk.Label(toolbar, text="TLD:").pack(side="left", padx=(12, 2))
            self.list_tld_var = tk.StringVar()
            self.list_tld_var.trace_add("write", lambda *a: self._refresh_lists())
            ttk.Entry(toolbar, textvariable=self.list_tld_var, width=8).pack(side="left")
            ttk.Button(toolbar, text="View addresses",
                       command=self._view_list_addresses).pack(side="left", padx=8)
            self.list_frame, self.list_tree = self._make_tree(frame, [
                ("name", "List", 180, "w", True),
                ("count", "Addresses", 80, "e", True),
                ("created", "Created", 110, "w", True),
                ("dupes", "Dupes", 70, "e", True),
                ("last_verified", "Last verified", 130, "w", True),
                ("last_result", "Last result", 150, "w", True),
            ])
            self.list_frame.pack(fill="both", expand=True, padx=8, pady=4)
            self._lists_empty_label = self._empty_label(frame, "No lists yet. Import a TXT file (one "
                              "address per line) or a CSV file with an email "
                              "column. Duplicates are removed on import; "
                              "sample-emails.csv is included to try.")

        def _refresh_lists(self):
            tree = self.list_tree
            for item in tree.get_children(""):
                tree.delete(item)
            needle = self.list_search_var.get().strip().lower()
            tld = self.list_tld_var.get().strip().lower().strip(".") \
                if hasattr(self, "list_tld_var") else ""
            for lst in self.store.data.get("lists", []):
                if needle and needle not in lst.get("name", "").lower():
                    continue
                emails = lst.get("emails", [])
                if tld:
                    emails = filter_by_tld(emails, tld)
                    if not emails and lst.get("emails"):
                        continue
                last_counts = lst.get("last_counts", {}) or {}
                last_result = ", ".join(
                    f"{v} {n}" for v, n in
                    ((verdict, last_counts.get(verdict, 0)) for verdict in VERDICTS)
                    if n) or "-"
                tree.insert("", "end", iid=lst["id"], values=(
                    lst.get("name", ""), len(emails),
                    lst.get("created", ""), lst.get("duplicates_removed", 0),
                    lst.get("last_verified", "") or "-",
                    last_result))
            self._set_empty_visible(self._lists_empty_label,
                                    not tree.get_children(""))
            self._reapply_tree_sort(tree)

        def _view_list_addresses(self):
            lst = self._selected_list()
            if lst is None:
                messagebox.showinfo("View addresses", "Select a list first.")
                return
            tld = self.list_tld_var.get().strip() if hasattr(self, "list_tld_var") else ""
            emails = filter_by_tld(lst.get("emails", []), tld) if tld else list(lst.get("emails", []))
            dlg = tk.Toplevel(self)
            dlg.title("List: {}".format(lst.get("name", "")))
            dlg.geometry("560x420")
            self._register_dialog(dlg)
            stats = domain_stats([{"email": addr} for addr in emails])
            header = (f"{len(emails)} addresses"
                      f"{(' (TLD .' + tld.strip('.') + ')') if tld else ''}. "
                      f"Top domains: {', '.join(f'{pair[0]} ({pair[1]})' for pair in stats[:5]) or 'none'}")
            ttk.Label(dlg, text=header, wraplength=520, justify="left").pack(
                anchor="w", padx=8, pady=6)
            addr_frame = ttk.Frame(dlg)
            addr_frame.pack(fill="both", expand=True, padx=8, pady=4)
            text = self._themed_text(addr_frame, wrap="none")
            addr_vsb = ttk.Scrollbar(addr_frame, orient="vertical",
                                     command=text.yview)
            addr_hsb = ttk.Scrollbar(addr_frame, orient="horizontal",
                                     command=text.xview)
            text.configure(yscrollcommand=addr_vsb.set,
                           xscrollcommand=addr_hsb.set)
            text.grid(row=0, column=0, sticky="nsew")
            addr_vsb.grid(row=0, column=1, sticky="ns")
            addr_hsb.grid(row=1, column=0, sticky="ew")
            addr_frame.rowconfigure(0, weight=1)
            addr_frame.columnconfigure(0, weight=1)
            text.insert("1.0", "\n".join(emails) if emails else "(no addresses match)")
            text.configure(state="disabled")
            ttk.Button(dlg, text="Close", command=dlg.destroy).pack(pady=6)

        def _import_list(self):
            path = filedialog.askopenfilename(
                title="Import list",
                filetypes=[("Text/CSV", "*.txt *.csv"), ("All files", "*.*")])
            if not path:
                return
            try:
                with open(path, encoding="utf-8-sig", errors="replace") as fh:
                    text = fh.read()
            except OSError as exc:
                messagebox.showerror("Import", f"Could not read file: {exc}")
                return
            emails, summary = parse_import_detailed(text)
            if not emails:
                messagebox.showinfo("Import", "No email addresses found in that file.")
                return
            name = os.path.splitext(os.path.basename(path))[0]
            lst = new_list(name, emails)
            self.store.data["lists"].append(lst)
            self.store.save()
            self.refresh_all()
            message = (f"{len(lst['emails'])} addresses imported "
                       f"into '{name}' ({lst['duplicates_removed']} "
                       "duplicates removed).")
            if summary["header_recognised"]:
                message += (f"\nEmail column recognised: '{summary['header']}' "
                            f"(delimiter '{summary['delimiter']}').")
            elif summary["delimiter"] != ",":
                message += f"\nDelimiter detected: '{summary['delimiter']}'."
            if summary["invalid_rows"]:
                shown = ", ".join(cell for _rno, cell in summary["invalid_rows"][:5])
                message += (f"\n{len(summary['invalid_rows'])} row(s) did not "
                            "look like addresses (still imported; they will "
                            f"report Invalid when verified): {shown}")
            messagebox.showinfo("Import", message)

        def _selected_list(self):
            selection = self.list_tree.selection()
            if not selection:
                return None
            for lst in self.store.data.get("lists", []):
                if lst["id"] == selection[0]:
                    return lst
            return None

        def _verify_selected_list(self):
            lst = self._selected_list()
            if lst is None:
                messagebox.showinfo("Verify list", "Select a list first.")
                return
            if self._bulk_running:
                messagebox.showinfo("Verify list", "A bulk verification is already running.")
                return
            emails = list(lst.get("emails", []))
            skipped = 0
            if self.settings.get("skip_verified"):
                # Opt-in: skip addresses verified within the last
                # N days (a cached verdict is labelled with its
                # original checked_at in the Results table, L9).
                try:
                    days = max(1, min(365, int(self.settings.get("skip_verified_days", 30))))
                except (TypeError, ValueError):
                    days = 30
                now = datetime.now()
                recent = set()
                for item in self.store.data.get("results", []):
                    if not isinstance(item, dict):
                        continue
                    try:
                        when = datetime.strptime(item.get("checked_at", ""),
                                                 "%Y-%m-%d %H:%M:%S")
                    except (TypeError, ValueError):
                        continue
                    if (now - when).days < days:
                        recent.add(item.get("email", "").lower())
                kept = [e for e in emails if e.lower() not in recent]
                skipped = len(emails) - len(kept)
                emails = kept
                if not emails:
                    messagebox.showinfo(
                        "Verify list",
                        f"All addresses in '{lst['name']}' were verified "
                        f"within the last {days} days -- nothing to do. "
                        "Turn off 'Skip already verified' in Settings to "
                        "re-verify them.")
                    return
            self.nb.select(3)
            self._start_bulk(emails, source=lst["name"], list_id=lst["id"],
                             skipped=skipped)

        def _delete_list(self):
            lst = self._selected_list()
            if lst is None:
                messagebox.showinfo("Delete list", "Select a list first.")
                return
            if not messagebox.askyesno("Delete list",
                                       f"Delete list '{lst['name']}' "
                                       f"({len(lst.get('emails', []))} addresses)?"):
                return
            self.store.data["lists"] = [item for item in self.store.data["lists"]
                                        if item["id"] != lst["id"]]
            self.store.save()
            self.refresh_all()

        # -- Results tab -----------------------------------------------------
        def _build_results(self):
            frame = self.tab_results
            toolbar = ttk.Frame(frame)
            toolbar.pack(fill="x", padx=8, pady=6)
            ttk.Label(toolbar, text="Filter:").pack(side="left")
            self._result_filter = ttk.Combobox(
                toolbar, values=["All"] + VERDICTS, state="readonly", width=12)
            self._result_filter.set("All")
            self._result_filter.bind("<<ComboboxSelected>>",
                                     lambda e: self._refresh_results())
            self._result_filter.pack(side="left", padx=4)
            ttk.Label(toolbar, text="Search:").pack(side="left", padx=(8, 2))
            self._search_var = tk.StringVar()
            self._search_var.trace_add("write", lambda *a: self._refresh_results())
            ttk.Entry(toolbar, textvariable=self._search_var, width=26).pack(side="left")
            ttk.Button(toolbar, text="Export CSV...",
                       command=self._export_results).pack(side="left", padx=8)
            ttk.Button(toolbar, text="Clear results",
                       command=self._clear_results).pack(side="left")
            self.bulk_status = ttk.Label(frame, text="Idle.")
            self.bulk_status.pack(anchor="w", padx=8)
            self.bulk_progress = ttk.Progressbar(frame, mode="determinate")
            self.bulk_progress.pack(fill="x", padx=8, pady=2)
            bulk_btns = ttk.Frame(frame)
            bulk_btns.pack(fill="x", padx=8, pady=2)
            self.bulk_pause_btn = ttk.Button(bulk_btns, text="Pause",
                                             command=self._pause_bulk, state="disabled")
            self.bulk_pause_btn.pack(side="left", padx=2)
            self.bulk_resume_btn = ttk.Button(bulk_btns, text="Resume",
                                              command=self._resume_bulk,
                                              state="disabled")
            self.bulk_resume_btn.pack(side="left", padx=2)
            self.bulk_stop_btn = ttk.Button(bulk_btns, text="Stop",
                                            command=self._stop_bulk,
                                            state="disabled")
            self.bulk_stop_btn.pack(side="left", padx=2)
            self.result_frame, self.result_tree = self._make_tree(frame, [
                ("email", "Email", 230, "w", True),
                ("verdict", "Verdict", 80, "w", True),
                ("reason", "Reason", 300, "w", True),
                ("smtp", "SMTP", 50, "e", True),
                ("mx", "MX host", 160, "w", True),
                ("ms", "ms", 50, "e", True),
            ])
            self.result_frame.pack(fill="both", expand=True, padx=8, pady=4)
            self.result_tree.bind("<Double-1>", self._show_result_detail)
            self._results_empty_label = self._empty_label(frame, "No results yet. Verify one address, or "
                              "import a list and verify it. Export is "
                              "formula-safe for Excel.")

        def _result_matches(self, item):
            if not isinstance(item, dict):
                return False
            verdict_filter = self._result_filter.get() if self._result_filter else "All"
            if verdict_filter != "All" and item.get("verdict") != verdict_filter:
                return False
            needle = self._search_var.get().strip().lower() if self._search_var else ""
            if needle:
                return needle in item.get("email", "").lower()
            return True

        def _filtered_results(self):
            return [item for item in self.store.data.get("results", [])
                    if self._result_matches(item)]

        def _append_result_row(self, item, idx):
            """Insert one row (append-only bulk updates, M9)."""
            if not self._result_matches(item):
                return
            self.result_tree.insert("", "end", iid=f"r{idx}", values=(
                item.get("email", ""), item.get("verdict", ""),
                item.get("reason", ""),
                "" if item.get("smtp_code") is None else item.get("smtp_code"),
                item.get("mx_host", ""), item.get("duration_ms", "")),
                tags=(item.get("verdict", "Unknown"),))
            self._set_empty_visible(self._results_empty_label, False)

        def _refresh_results(self):
            tree = self.result_tree
            for item in tree.get_children(""):
                tree.delete(item)
            for idx, item in enumerate(self.store.data.get("results", [])):
                if not self._result_matches(item):
                    continue
                tree.insert("", "end", iid=f"r{idx}", values=(
                    item.get("email", ""), item.get("verdict", ""),
                    item.get("reason", ""),
                    "" if item.get("smtp_code") is None else item.get("smtp_code"),
                    item.get("mx_host", ""), item.get("duration_ms", "")),
                    tags=(item.get("verdict", "Unknown"),))
            self._set_empty_visible(self._results_empty_label,
                                    not tree.get_children(""))
            self._reapply_tree_sort(tree)

        def _show_result_detail(self, event=None):
            selection = self.result_tree.selection()
            if not selection:
                return
            try:
                index = int(selection[0][1:])
            except (ValueError, IndexError):
                return
            results = self.store.data.get("results", [])
            if index >= len(results):
                return
            item = results[index]
            dlg = tk.Toplevel(self)
            dlg.title("Result: {}".format(item.get("email", "")))
            dlg.geometry("560x380")
            self._register_dialog(dlg)
            text = self._themed_text(dlg, wrap="word")
            text.pack(fill="both", expand=True, padx=8, pady=8)
            lines = [
                "Email: {}".format(item.get("email", "")),
                "Verdict: {}".format(item.get("verdict", "")),
                "Reason: {}".format(item.get("reason", "")),
                "Reason code: {}".format(item.get("reason_code", "")),
                "SMTP code: %s" % (item.get("smtp_code")
                                   if item.get("smtp_code") is not None else "-"),
                # v2.0 L1: show the greeting banner when the stored
                # result carries one (a refused greeting).
                *(["Greeting: {}".format(item["banner"])]
                  if item.get("banner") else []),
                "TLS: {}".format("yes (STARTTLS negotiated)" if item.get("tls") else "no"),
                "MX host: %s" % (item.get("mx_host") or "-"),
                "Duration: {} ms".format(item.get("duration_ms", "")),
                "Checked at: {}".format(item.get("checked_at", "")),
                "",
                "Checks: " + ", ".join(f"{k}={v}"
                                       for k, v in item.get("checks", {}).items()),
            ]
            text.insert("1.0", "\n".join(lines))
            text.configure(state="disabled")
            ttk.Button(dlg, text="Close", command=dlg.destroy).pack(pady=6)

        def _export_results(self):
            all_results = self.store.data.get("results", [])
            if not all_results:
                messagebox.showinfo("Export", "No results to export yet.")
                return
            # Export the filtered view when a filter/search is
            # active (L5); otherwise export everything.
            filtered = self._filtered_results()
            if len(filtered) < len(all_results):
                results = filtered
                note = (f" (filtered view: {len(filtered)} of "
                        f"{len(all_results)} results)")
            else:
                results = all_results
                note = ""
            path = filedialog.asksaveasfilename(
                title="Export results CSV", defaultextension=".csv",
                filetypes=[("CSV", "*.csv")])
            if not path:
                return
            try:
                count = write_results_csv(results, path)
            except OSError as exc:
                messagebox.showerror("Export", f"Could not write file: {exc}")
                return
            messagebox.showinfo("Export", f"{count} results exported to {path}.{note}")

        def _clear_results(self):
            if not self.store.data.get("results"):
                return
            if not messagebox.askyesno("Clear results",
                                       "Delete all stored results?"):
                return
            self.store.data["results"] = []
            self._appended_result_ids = set()
            self.store.save()
            self.refresh_all()

        # -- Bulk wiring -----------------------------------------------------
        def _update_bulk_buttons(self, mode):
            """Button states that tell the truth (L8): idle -- all
            disabled; running -- Pause/Stop on; paused -- Resume/Stop on."""
            states = {
                "idle": ("disabled", "disabled", "disabled"),
                "running": ("normal", "disabled", "normal"),
                "paused": ("disabled", "normal", "normal"),
            }
            pause, resume, stop = states.get(mode, states["idle"])
            self.bulk_pause_btn.config(state=pause)
            self.bulk_resume_btn.config(state=resume)
            self.bulk_stop_btn.config(state=stop)

        def _start_bulk(self, emails, source="", list_id=None, skipped=0):
            if self._bulk_running:
                return
            verifier = Verifier(settings=self.settings)
            self.bulk = BulkVerifier(
                verifier, emails,
                on_result=lambda r: self.after(0, self._on_bulk_result, r),
                on_progress=lambda d, t: self.after(0, self._on_bulk_progress, d, t),
                on_done=lambda s: self.after(0, self._on_bulk_done, s),
                concurrency=self.settings.get("concurrency", 3),
                courtesy_delay=self.settings.get("courtesy_delay", 1.0))
            self._bulk_running = True
            self._bulk_list_id = list_id
            self._bulk_skipped = skipped
            self._update_bulk_buttons("running")
            if hasattr(self, "bulk_progress"):
                self.bulk_progress["maximum"] = max(1, self.bulk.total)
                self.bulk_progress["value"] = 0
            self.bulk_status.config(text=f"Verifying {source or 'list'}: "
                                    f"0/{self.bulk.total} ...")
            self.bulk.start()

        def _on_bulk_result(self, result):
            if self._closed:
                return
            # Append-only: one row per result, no full rebuild (M9).
            idx = len(self.store.data["results"])
            if not self._append_result(result):
                return  # already appended by the close-time merge (M6)
            self._append_result_row(result, idx)
            if idx % 10 == 9:
                self._refresh_dashboard_text()

        def _on_bulk_progress(self, done, total):
            if self._closed:
                return
            self.bulk_status.config(text=f"Verifying: {done}/{total} ...")
            if hasattr(self, "bulk_progress"):
                self.bulk_progress["maximum"] = max(1, total)
                self.bulk_progress["value"] = done

        def _on_bulk_done(self, summary):
            if self._closed:
                return
            try:
                if not self.winfo_exists():
                    return
            except Exception:
                return
            self._bulk_running = False
            self._update_bulk_buttons("idle")
            if hasattr(self, "bulk_progress"):
                self.bulk_progress["value"] = summary.get("done", 0)
            # Record per-list verification status (L9).
            if self._bulk_list_id:
                for lst in self.store.data.get("lists", []):
                    if lst.get("id") == self._bulk_list_id:
                        lst["last_verified"] = datetime.now().strftime("%Y-%m-%d %H:%M")
                        lst["last_counts"] = dict(summary.get("counts", {}))
                        break
                self._bulk_list_id = None
            try:
                self.store.save()
            except OSError:
                pass
            counts = summary.get("counts", {})
            status = (f"Done: {summary.get('done', 0)} checked "
                      f"({summary.get('duplicates', 0)} duplicates skipped). "
                      + ", ".join(f"{v} {counts.get(v, 0)}"
                                  for v in VERDICTS if counts.get(v, 0)))
            if self._bulk_skipped:
                status += f" ({self._bulk_skipped} already verified, skipped.)"
                self._bulk_skipped = 0
            self.bulk_status.config(text=status)
            self.refresh_all()

        def _pause_bulk(self):
            if self.bulk:
                self.bulk.pause()
                self._update_bulk_buttons("paused")
                self.bulk_status.config(text="Paused.")

        def _resume_bulk(self):
            if self.bulk:
                self.bulk.resume()
                self._update_bulk_buttons("running")
                self.bulk_status.config(text="Resumed.")

        def _stop_bulk(self):
            if self.bulk:
                self.bulk.stop()
                self._update_bulk_buttons("idle")
                self.bulk_status.config(text="Stopping...")

        # -- Settings --------------------------------------------------------
        def _build_settings(self):
            frame = self.tab_settings
            # The button row is pinned below the scrollable canvas
            # (L8): inside the canvas it was clipped at 900x600 --
            # only the top sliver of Save settings was visible at
            # the window's bottom edge, behind a scroll the user
            # had to discover. Packed first, side bottom, so the
            # canvas takes only the remaining space.
            btns = ttk.Frame(frame)
            btns.pack(side="bottom", fill="x", padx=8, pady=6)
            self._settings_save_btn = ttk.Button(
                btns, text="Save settings", command=self._save_settings)
            self._settings_save_btn.pack(side="left", padx=2)
            ttk.Button(btns, text="Backup data",
                       command=self._backup_data).pack(side="left", padx=2)
            ttk.Button(btns, text="Restore data...",
                       command=self._restore_data).pack(side="left", padx=2)
            ttk.Button(btns, text="Toggle theme (Ctrl+T)",
                       command=self._toggle_theme).pack(side="left", padx=2)
            # Scrollable: the settings list grew past the window
            # height in v1.1 (9 rows + 4 checkbuttons + theme +
            # buttons + info). A canvas keeps every row reachable
            # at the 540 px minimum height.
            pal = THEMES[self._theme]
            self._settings_canvas = tk.Canvas(frame, highlightthickness=0,
                                              bg=pal["bg"])
            vsb = ttk.Scrollbar(frame, orient="vertical",
                                command=self._settings_canvas.yview)
            self._settings_canvas.configure(yscrollcommand=vsb.set)
            self._settings_canvas.pack(side="left", fill="both", expand=True)
            vsb.pack(side="right", fill="y")
            inner = ttk.Frame(self._settings_canvas)
            self._settings_window = self._settings_canvas.create_window(
                (0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda _e: self._settings_canvas.configure(
                scrollregion=self._settings_canvas.bbox("all")))
            self._settings_canvas.bind(
                "<Configure>",
                lambda e: self._settings_canvas.itemconfig(
                    self._settings_window, width=e.width))
            self._settings_canvas.bind("<MouseWheel>", self._settings_scroll)
            self._settings_canvas.bind("<Button-4>", self._settings_scroll)
            self._settings_canvas.bind("<Button-5>", self._settings_scroll)
            grid = ttk.Frame(inner)
            grid.pack(fill="x", padx=8, pady=8)
            self._setting_vars = {}
            rows = [
                ("probe_sender", "Probe sender (MAIL FROM):",
                 "An address on a domain you own. The probe never sends mail."),
                ("dns_server", "DNS server:",
                 "UDP DNS server for MX/TXT lookups (default 8.8.8.8)."),
                ("dns_port", "DNS port:",
                 "UDP/TCP DNS port (default 53)."),
                ("smtp_port", "SMTP port:",
                 "Probe port -- 25 is the default. Try 587 with STARTTLS "
                 "if port 25 is blocked on your network."),
                ("smtp_timeout", "SMTP timeout (seconds):", "Per-probe TCP timeout."),
                ("dns_timeout", "DNS timeout (seconds):", "Per DNS query timeout."),
                ("dns_retries", "DNS retries:", "Retries per DNS query."),
                ("concurrency", "Bulk concurrency (1-10):", "Parallel probe workers."),
                ("courtesy_delay", "Courtesy delay (seconds):",
                 "Wait between probes to the same domain."),
                ("skip_verified_days", "Skip re-verify within (days):",
                 "Only used when 'Skip already verified' below is on."),
            ]
            for row, (key, label, hint) in enumerate(rows):
                ttk.Label(grid, text=label).grid(row=row, column=0, sticky="w", pady=3)
                var = tk.StringVar(value=str(self.settings.get(key, "")))
                self._setting_vars[key] = var
                ttk.Entry(grid, textvariable=var, width=28).grid(
                    row=row, column=1, sticky="w", pady=3, padx=6)
                ttk.Label(grid, text=hint, wraplength=360).grid(
                    row=row, column=2, sticky="w", pady=3)
            check_row = len(rows)
            self._catchall_var = tk.BooleanVar(
                value=bool(self.settings.get("catch_all_probe", True)))
            ttk.Checkbutton(grid, text="Catch-all probe (one random address per domain)",
                            variable=self._catchall_var).grid(
                row=check_row, column=0, columnspan=3, sticky="w", pady=3)
            self._spf_var = tk.BooleanVar(
                value=bool(self.settings.get("check_spf_dmarc", True)))
            ttk.Checkbutton(grid, text="Check SPF / DMARC TXT records",
                            variable=self._spf_var).grid(
                row=check_row + 1, column=0, columnspan=3, sticky="w", pady=3)
            self._starttls_var = tk.BooleanVar(
                value=bool(self.settings.get("use_starttls", False)))
            ttk.Checkbutton(grid, text="Offer STARTTLS when the server advertises it",
                            variable=self._starttls_var).grid(
                row=check_row + 2, column=0, columnspan=3, sticky="w", pady=3)
            self._skip_var = tk.BooleanVar(
                value=bool(self.settings.get("skip_verified", False)))
            ttk.Checkbutton(grid, text="Skip addresses already verified (within the days above)",
                            variable=self._skip_var).grid(
                row=check_row + 3, column=0, columnspan=3, sticky="w", pady=3)
            ttk.Label(grid, text="Theme:").grid(row=check_row + 4, column=0,
                                                sticky="w", pady=3)
            self._theme_var = tk.StringVar(value=self._theme)
            ttk.Combobox(grid, textvariable=self._theme_var,
                         values=["Light", "Dark"], state="readonly",
                         width=12).grid(row=check_row + 4, column=1, sticky="w")
            info = (f"Data file: {self.store.data_file}\nSchema v{SCHEMA_VERSION}. "
                    "Backups keep the newest 7 in "
                    "backups/. Data is stored locally only -- nothing is "
                    "uploaded anywhere.")
            self._empty_label(inner, info)
            # Wheel scrolling must work over the inner frame's
            # children too (L3): binding only the canvas means
            # scrolling over an entry or checkbutton -- most of
            # the tab -- does nothing, because the event goes to
            # the child widget.
            def _bind_wheel(widget):
                for event in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                    widget.bind(event, self._settings_scroll, add="+")
                for child in widget.winfo_children():
                    _bind_wheel(child)

            _bind_wheel(inner)

        def _settings_scroll(self, event):
            """Mouse-wheel scrolling for the Settings canvas."""
            if getattr(event, "num", None) == 4:
                self._settings_canvas.yview_scroll(-1, "units")
            elif getattr(event, "num", None) == 5:
                self._settings_canvas.yview_scroll(1, "units")
            elif getattr(event, "delta", 0):
                self._settings_canvas.yview_scroll(
                    -1 if event.delta > 0 else 1, "units")

        def _save_settings(self):
            errors = []
            clamped = []
            for key, var in self._setting_vars.items():
                raw = var.get().strip()
                if key in ("smtp_timeout", "dns_timeout", "dns_retries", "concurrency",
                           "smtp_port", "dns_port", "skip_verified_days",
                           "courtesy_delay"):
                    # One source of truth for the bounds (v1.6 L2):
                    # coerce_setting() clamps and reports it, so the
                    # entry can show what was actually saved instead
                    # of the un-clamped value the user typed.
                    value, valid, was_clamped = coerce_setting(key, raw)
                    if not valid:
                        if key == "courtesy_delay":
                            errors.append("courtesy_delay must be a number.")
                        else:
                            errors.append(f"{key} must be a whole number.")
                        continue
                    self.settings[key] = value
                    if was_clamped:
                        clamped.append(f"{key} ({raw} → {value})")
                        var.set(str(value))
                elif key == "dns_server":
                    # An IPv4/IPv6 literal or a hostname (M2): a
                    # nonsense value used to be saved and then break
                    # every DNS lookup with no warning.
                    if _is_valid_dns_server(raw):
                        self.settings[key] = raw
                    else:
                        errors.append("DNS server must be an IPv4/IPv6 "
                                      "address or a hostname.")
                elif key == "probe_sender":
                    ok, _code, _reason = validate_syntax(raw)
                    if not ok:
                        errors.append("Probe sender is not a valid email address.")
                    else:
                        self.settings[key] = raw
                else:
                    self.settings[key] = raw
            self.settings["catch_all_probe"] = bool(self._catchall_var.get())
            self.settings["check_spf_dmarc"] = bool(self._spf_var.get())
            self.settings["use_starttls"] = bool(self._starttls_var.get())
            self.settings["skip_verified"] = bool(self._skip_var.get())
            theme = self._theme_var.get()
            if theme in THEMES and theme != self._theme:
                self._theme = theme
                self.settings["theme"] = theme
            try:
                self.store.save()
            except OSError as exc:
                errors.append(f"Could not save: {exc}")
            self._apply_theme()
            if errors:
                message = "\n".join(errors)
                if clamped:
                    message += ("\n\nClamped to range and saved as shown: "
                                + ", ".join(clamped) + ".")
                messagebox.showwarning("Settings", message)
            elif clamped:
                messagebox.showinfo(
                    "Settings",
                    "Settings saved. Clamped to range: "
                    + ", ".join(clamped) + ".")
            else:
                messagebox.showinfo("Settings", "Settings saved.")

        # -- data actions / dialogs ------------------------------------------
        def _backup_data(self):
            try:
                dest = self.store.backup()
            except OSError as exc:
                messagebox.showerror("Backup", f"Backup failed: {exc}")
                return
            messagebox.showinfo("Backup", f"Backup saved to:\n{dest}")

        def _restore_data(self):
            path = filedialog.askopenfilename(
                title="Restore data",
                filetypes=[("JSON backup", "*.json"), ("All files", "*.*")])
            if not path:
                return
            if not messagebox.askyesno(
                    "Restore data",
                    "Replace the current data with this backup? A safety "
                    "copy of the current data is kept first."):
                return
            try:
                safety = self.store.restore(path)
            except (OSError, ValueError) as exc:
                messagebox.showerror("Restore", f"Restore failed: {exc}")
                return
            self.settings = self.store.data["settings"]
            self._theme = self.settings.get("theme", "Light")
            self.refresh_all()
            self._apply_theme()
            messagebox.showinfo("Restore", f"Data restored. Safety copy kept at:\n{safety}")

        def _show_about(self):
            messagebox.showinfo(
                "About EmailVerifier Pro",
                f"EmailVerifier Pro v{APP_VERSION} by Tetra Technology.\n\n"
                "Syntax + DNS + SMTP handshake verification. "
                "No email is ever sent.\n\n"
                "Licensed under the Apache License 2.0.")

        def _show_responsible_use(self):
            messagebox.showinfo(
                "Responsible use",
                "Verify only lists you own or have consent to contact, "
                "and respect provider terms.\n\n"
                "Probes are a polite handshake that stops before any "
                "message is sent. Keep concurrency low and the courtesy "
                "delay on -- hammering a mail server is not polite, and "
                "many providers block probes, so Unknown is a normal, "
                "honest result.")

        def refresh_all(self):
            self._refresh_dashboard_text()
            self._refresh_lists()
            self._refresh_results()

        def _finish_bulk_on_close(self):
            """Stop the bulk run, wait a realistic probe budget for
            the in-flight probe, then merge any results the workers
            finished but the GUI thread never marshalled (M6).
            Without the merge, closing mid-bulk silently lost the
            in-flight result even though its probe had completed:
            _on_bulk_result is marshalled with after(), and a
            queued callback never runs once the window is gone.
            Also callable without closing (tests), in which case
            the window stays alive and queued callbacks are
            discarded by the _append_result id guard."""
            bulk = self.bulk
            if bulk is None:
                self._bulk_running = False
                return
            try:
                self.bulk_status.config(
                    text="Finishing the in-flight probe…")
                self.update_idletasks()
            except Exception:
                pass
            bulk.stop()
            # A probe can legitimately take up to smtp_timeout plus
            # the DNS retries; waiting only 2 s cut it off (M6).
            # The wait returns as soon as the watcher finishes, so
            # this is a budget, not a fixed delay.
            def _int(key, default):
                try:
                    return int(self.settings.get(key, default))
                except (TypeError, ValueError):
                    return default

            budget = (_int("smtp_timeout", 10)
                      + _int("dns_timeout", 5)
                      * (_int("dns_retries", 2) + 1) + 2)
            budget = max(2.0, min(30.0, float(budget)))
            bulk.wait(timeout=budget)
            for result in bulk.results:
                if self._append_result(result):
                    idx = len(self.store.data["results"]) - 1
                    try:
                        self._append_result_row(result, idx)
                    except Exception:
                        pass
            self._bulk_running = False

        def _on_close(self):
            # Mark closed FIRST so worker callbacks discard
            # their results instead of touching dead widgets
            # (M6), then wait briefly for the in-flight
            # single-verify thread as well as the bulk watcher
            # -- a bulk watcher that is still running after its
            # wait would otherwise marshal on_done onto a
            # destroyed window, and a result landing after the
            # save would be lost.
            self._closed = True
            if self._single_thread is not None \
                    and self._single_thread.is_alive():
                self._single_thread.join(timeout=2.0)
            # A single probe that finished during the join has its
            # result stashed by the worker (M2): merge it before
            # the save, reusing the _append_result id guard, so a
            # result _on_single_done already appended is never
            # duplicated. _single_cancelled is set only after the
            # merge -- at this point it still means "the user
            # cancelled", and a user-cancelled result must not be
            # merged back in.
            if self._single_pending_result is not None \
                    and not self._single_cancelled:
                self._append_result(self._single_pending_result)
                self._single_pending_result = None
            self._single_cancelled = True
            if self._bulk_running and self.bulk is not None:
                self._finish_bulk_on_close()
            try:
                self.store.save()
            except OSError:
                pass
            self.destroy()


def main(argv=None):
    if tk is None:
        sys.stderr.write("Tkinter is not available. Install Python 3.9+ "
                         "with Tkinter (python.org installer includes it).\n")
        return 2
    app = App()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
