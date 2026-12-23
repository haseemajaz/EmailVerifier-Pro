# EmailVerifier Pro

**A desktop email verifier that checks syntax, DNS and the mail server's own answer — and never sends an email.**

EmailVerifier Pro v1.9.0 by **Tetra Technology** is a single-file Python desktop app (Tkinter, standard library only — no pip installs). Import a list, and it verifies each address with a syntax check, an MX/DNS lookup, and a polite SMTP handshake probe (HELO, MAIL FROM, RCPT TO, QUIT). No message is ever composed or sent.

> **Copyright © 2026 Tetra Technology.** Licensed under the [Apache License 2.0](LICENSE) — free to use, copy, modify, and distribute under its terms.

## Highlights

- **No email is ever sent** — verification stops after RCPT TO and sends QUIT. There is no send path in this app at all.
- **Honest verdicts** — Valid, Invalid, Risky, Disposable, Unknown, Role, Free. Every result carries a reason code, a human reason, the SMTP code, whether STARTTLS was negotiated, the MX host used, and the check duration. When a server greylists, blocks probes, or cannot be reached, the result stays **Unknown** — never guessed. 530 (STARTTLS required) is Unknown, 552 (mailbox full) is Risky because the mailbox exists, and 554 / 500 / 501 / 503 are inconclusive — only 550 / 551 / 553 prove the mailbox does not exist.
- **Syntax validation** — RFC 5322-ish rules, length limits, no consecutive dots, IDN / punycode via the stdlib `idna` codec. A trailing dot (a valid fully-qualified domain name) is accepted; quoted local parts are rejected with their own reason code saying they are not supported.
- **Minimal DNS client** — MX lookup with A/AAAA fallback and TXT lookup for SPF/DMARC presence, built on stdlib `socket` + `struct` over UDP, with a TCP retry when a reply arrives truncated (TC bit). EDNS0 is advertised (1232-byte UDP payload) so large TXT answers arrive over UDP; a server that answers FORMERR / BADVERS to EDNS0 is retried once without it. A CNAME answer is followed (max 3 hops) instead of reading as "no MX"; a chain that runs out of hops reports Unknown, not a false Invalid. TXT results are cached per domain, but a failed TXT lookup is never cached — one transient timeout must not poison a whole bulk run — and a failed lookup reports "not checked", never a false "not found". A null MX (RFC 7505) is honoured: a domain that accepts no mail is never probed at its web IP. No dnspython, no third-party DNS library. Configurable server (IPv4, IPv6 or hostname), port, timeout and retries. A value that looks like an IPv4 address but is not one (256.256.256.256, 8.8.8.888) is refused when saving, instead of silently breaking every lookup; a hostname server is resolved once per verifier, not once per lookup.
- **SMTP probe** — banner, EHLO/HELO, optional STARTTLS when the server advertises it (off by default; TLS is only ever reported when it was actually negotiated — including when STARTTLS is advertised after a HELO fallback), MAIL FROM with your probe sender, RCPT TO, QUIT. After a STARTTLS upgrade EHLO is re-issued on the TLS connection (RFC 3207) before MAIL FROM, as most servers require — a MAIL FROM sent without it is answered 503. Configurable port (default 25 — try 587 with STARTTLS if port 25 is blocked on your network) and IPv6-capable. Parses 250 / 550 / 551 / 553 / 450 / 451 / 452 / 530 / 552 / 554 / 500 / 501 / 503, so greylisting reads as Risky and a hard reject reads as Invalid.
- **Catch-all detection** — three-state: a random-address probe that is accepted (250) means catch-all, rejected (5xx) means not catch-all, and a greylisted/inconclusive probe means "unknown" and reports Risky instead of a false Valid. One probe per domain per app session — bulk runs share one verifier, and single verifies reuse the app's verifier — cached, and serialised across bulk workers.
- **Disposable, free and role flags** — a curated disposable-domain list (~90 domains), free-provider list, and role-account list (admin, support, info, postmaster, …). The flags are preserved in the reason even when the probe rejects the address, instead of being silently dropped.
- **Bulk verification** — threaded worker pool (1–10, default 3), pause / resume / stop, progress bar, per-domain MX and catch-all caches (locked), a courtesy delay between probes to the same domain that holds across workers — Stop / Pause during the delay runs no further probe — and dedup on import. Rows are appended as results arrive instead of rebuilding the whole table, and closing mid-bulk keeps every result the workers already finished; closing mid-single-verify keeps the finished result too.
- **Lists** — TXT/CSV import (email column detected by header, otherwise the column with the most `@` cells; `,` `;` and tab delimiters recognised, with an import summary that reports rows that did not look like addresses, including rows too short for the email column), de-duplication, domain/TLD filter (leading and trailing dots are ignored, so `com.`, `.com.` and `COM.` all filter like `com`; a stored `a@example.com.` is the same address as `a@example.com`), search, address view with top-domain breakdown, verify-a-list, delete. Each list shows its last-verified time and verdict breakdown, and an opt-in "skip already verified" setting re-verifies only addresses older than N days.
- **Results** — sortable/filterable table (click a heading again to reverse; the sort survives refreshes), status colours in light and dark, double-click for full detail (including SPF/DMARC, TLS and catch-all state), formula-safe CSV export of the filtered view (cells starting with `= + - @` or a tab/CR, or with a formula trigger after leading whitespace/control characters, are neutralised for Excel), clear.
- **Settings** — probe sender, SMTP port, STARTTLS on/off, SMTP/DNS timeouts, DNS retries, DNS server and port, concurrency, courtesy delay, catch-all probe on/off, SPF/DMARC check on/off, skip-already-verified, theme, backup/restore. Hand-edited settings with the wrong type are reset to defaults with a warning instead of crashing later; a corrupt backup is refused before it can overwrite good data, as is a backup from a newer app version.
- **Light and dark themes** — complete palettes for both, including dialogs (open dialogs re-theme when you toggle), checkbuttons and comboboxes, scrollbars everywhere, empty-state guidance that hides once a table has rows. The Dashboard verdict bars are coloured by verdict in both themes, and the Settings buttons stay visible at 900×600. Shortcuts: Ctrl+1…5 tabs, F5 refresh, Ctrl+T theme. Single-address verification runs on a worker thread with Cancel, so the window never freezes during a probe.
- **Local data, backup/restore** — everything lives in `emailverifier_data.json` next to the app; Dashboard/Settings back it up and restore it with a safety copy first. Automatic rotating backups in `backups/` (keep 7). Atomic saves.

## Quick start (Windows)

1. Unzip the release into its own folder, e.g. `Documents\EmailVerifier\` — don't run the app from inside the zip.
2. Check Python: press `Win+R`, type `cmd`, run `py --version`. You need **Python 3.9+** from [python.org](https://www.python.org/downloads/) with "Add Python to PATH" ticked (not the Microsoft Store version — the python.org installer includes Tkinter).
3. Double-click `RUN.bat`, or run:

   ```bat
   py emailverifier-pro.py
   ```

4. Follow the Dashboard first-run checklist: **set your probe sender in Settings** (use an address on a domain you own), then verify one address, then import a list.

On macOS/Linux: `python3 emailverifier-pro.py` (Python 3.9+ with Tkinter).

Sample file to test with: [sample-emails.csv](sample-emails.csv) (fictional addresses only). [emailverifier_data.example.json](emailverifier_data.example.json) shows the shape of the data file the app creates — example only.

## Responsible use

Verify only lists you own or have consent to contact, and respect provider terms. Probing an MX is a polite handshake that stops before any message is sent, but hammering a server is not polite — keep concurrency low and the courtesy delay on. Tetra Technology is not responsible for a provider blocking a probe, or for decisions you make from verification results.

## Status and honest limits

- **Version 1.9.0** (24 Dec 2026) — see [CHANGELOG-v1.9.txt](CHANGELOG-v1.9.txt); earlier history in [CHANGELOG-v1.8.txt](CHANGELOG-v1.8.txt), [CHANGELOG-v1.6.txt](CHANGELOG-v1.6.txt), [CHANGELOG-v1.5.txt](CHANGELOG-v1.5.txt), [CHANGELOG-v1.4.txt](CHANGELOG-v1.4.txt), [CHANGELOG-v1.3.txt](CHANGELOG-v1.3.txt), [CHANGELOG-v1.2.txt](CHANGELOG-v1.2.txt), [CHANGELOG-v1.1.txt](CHANGELOG-v1.1.txt) and [CHANGELOG-v1.0.txt](CHANGELOG-v1.0.txt). 247 unit tests plus ruff (bug-catching subsets) and GUI smoke tests run in CI on 9 legs: Ubuntu 3.9/3.12/3.13/3.14, Windows 3.9/3.12/3.13/3.14, macOS 3.12. Data schema v1. Single file, stdlib only. Release zips are built by one deterministic script, `tools/package_release.py` (same script the tag workflow runs).
- **SMTP probes are blocked by many providers, so Unknown is common and normal.** Gmail, Outlook and many others accept, greylist, or refuse probes depending on sender reputation, IP, and rate. An Unknown result means "not proven", not "bad". A Valid result means the server accepted the address at probe time — it is not a guarantee the mailbox is monitored, or that a later message will be delivered.
- **Catch-all detection costs one extra probe per domain per app session** (only when the main probe is accepted, and only once per domain) and can be turned off in Settings; with it off, accept-all domains may read as Valid. When the catch-all probe itself is greylisted, the result is Risky, not Valid.
- **The disposable list is a heuristic**, not a blocklist: throwaway services appear and disappear constantly, and a domain can leave the list.
- **Not yet verified on a real Windows PC in this build: a live SMTP verification against a real MX, or the GUI on Windows.** Run the one-page checklist in [WINDOWS-ACCEPTANCE.md](WINDOWS-ACCEPTANCE.md) — verify one known-good and one known-bad address, check the verdicts match, and confirm the app starts from `RUN.bat` — before trusting bulk results.
- **Screenshot:** no screenshot is shipped with v1.9.0 — none has been captured on Windows yet, and a faked one would be worse than none. One will be added from a real Windows run.

## Licence

Apache License 2.0 — Copyright © 2026 Tetra Technology. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Companion to [MailForge Pro](https://github.com/haseemajaz/MailForge-Pro) by the same author; the two apps share data-file, theme, packaging and CI conventions but no code or data.
