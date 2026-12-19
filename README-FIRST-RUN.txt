EmailVerifier Pro v1.6.0 by Tetra Technology - First Run
Copyright (c) 2026 Tetra Technology. Licensed under the Apache License, Version 2.0.
========================================================================

EmailVerifier Pro NEVER sends an email. It checks syntax, DNS
(MX/SPF/DMARC) and the mail server's own answer to a polite
handshake probe (HELO, MAIL FROM, RCPT TO, QUIT).

STEP 1 - PYTHON
---------------
Windows: install Python 3.9+ from python.org and tick
"Add Python to PATH" (not the Microsoft Store version - the
python.org installer includes Tkinter). Check with:
    py --version
macOS/Linux: python3 --version (needs Tkinter installed).

STEP 2 - START THE APP
----------------------
Unzip the release into its own folder first - do NOT run the
app from inside the zip. Then double-click RUN.bat (Windows)
or run:  python3 emailverifier-pro.py

STEP 3 - SET YOUR PROBE SENDER
------------------------------
Open the Settings tab. Set "Probe sender" to an address on a
domain you own, e.g. verify@yourdomain.com. The probe uses it
as MAIL FROM so the receiving server can see who is asking.
It never sends mail, but some servers reject probes from
obviously fake senders (the default verify@example.com will
be rejected by stricter servers - that shows up as Unknown,
not as Invalid). If your network blocks outbound port 25,
set "SMTP port" to 587 and turn on STARTTLS in Settings.

STEP 4 - VERIFY ONE ADDRESS
---------------------------
Open the Verify tab, type an address you know is real, and
press Verify. Then type a made-up address at the same domain
(such as nosuchperson12345@yourdomain.com) and verify that
too. The first should read Valid (or Risky if the domain is
catch-all); the second should read Invalid. If both read
Unknown, the server is blocking probes - that is a normal,
honest result, not a fault in your list.

STEP 5 - IMPORT A LIST
----------------------
Lists tab > Import TXT/CSV. One address per line for TXT; for
CSV the app finds the email column, or uses the column with
the most '@' cells in a headerless file. Comma, semicolon and tab delimiters are recognised, and the
import summary tells you how many rows did not look like
addresses. Duplicates are removed on import. Try
sample-emails.csv first - it contains fictional addresses only.

STEP 6 - READ THE VERDICTS
---------------------------
Valid      - the server accepted the address at probe time.
Invalid    - bad syntax, no MX (including a null MX, which
             means the domain accepts no mail), or the server
             rejected it with 550/551/553.
Risky      - catch-all domain, greylisted (try again later),
             mailbox full (552 - the mailbox exists), or a
             transaction the server refused (554).
Disposable - known throwaway-mail domain.
Unknown    - the probe was inconclusive (server unreachable,
             timed out, or blocking probes; or it asked for
             STARTTLS/authentication first, 530; or it gave
             500/501/503). Not proven either way.
Role       - a shared inbox (support@, info@, admin@...), not a person.
Free       - accepted, on a free-mail provider (Gmail, Outlook...).
A role or free-mail note is also kept in the reason when the
probe rejects the address, so the flag is never lost.

YOUR DATA
---------
The app creates emailverifier_data.json next to
emailverifier-pro.py. It holds your lists, results and
settings. Backups go to backups/ (newest 7 kept). Never share
the data file or an exported CSV unless you mean to share the
list itself. See SETTINGS.txt.
