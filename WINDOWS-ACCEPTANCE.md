# Windows Acceptance Checklist — EmailVerifier Pro v2.0.0

Run this once on a real Windows PC before trusting bulk results.
It is not yet run for v2.0.0 — that is stated in the README.

## Setup

1. Unzip the release into its own folder (not inside the zip).
2. `py --version` — Python 3.9+ from python.org, "Add Python to
   PATH" ticked.
3. Double-click `RUN.bat`. The app opens on the Dashboard tab.

## Checks

1. **Starts cleanly.** No error dialog; Dashboard shows
   "Results stored: 0" and the first-run checklist.
2. **Probe sender.** Settings tab: set the probe sender to an
   address on a domain you own. Save settings — no warning.
3. **Known-good address.** Verify tab: verify an address you
   know exists (e.g. your own). Expect Valid — or Risky if the
   domain is catch-all, or Unknown if the server blocks probes.
   Record the verdict; it must match the server's behaviour,
   not a guess.
4. **Known-bad address.** Verify a made-up address at a domain
   you control (e.g. `nosuchperson12345@<your-domain>`). Expect
   Invalid — unless the domain is catch-all, in which case
   expect Risky.
5. **Bad syntax.** Verify `not-an-email`. Expect Invalid with a
   syntax reason code.
6. **Disposable.** Verify an address at `mailinator.com`.
   Expect Disposable.
7. **Sample list.** Lists tab: import `sample-emails.csv`.
   Expect 9 addresses imported (the bad-syntax row is imported
   as text and reports Invalid when verified — import does not
   filter). Verify the list; check pause/resume/stop work and
   the Results tab fills in.
8. **Export.** Results tab: export CSV, open in Excel. Check
   no cell starts a formula (the bad-syntax row's reason is
   plain text).
9. **Theme.** Ctrl+T twice: Dark then Light, window stays usable.
10. **Close mid-probe.** Start a verify, close the window while it is still running. No error dialog and no traceback on the console; the data file is intact when the app is opened again, and a probe that finished while closing is saved in the results.
11. **Backup/restore.** Backup data, then restore the backup;
    results are still there afterwards.
12. **Restart.** Close and reopen: lists and results persist.
13. **Single verify does not freeze.** Verify an address: the
    window stays responsive while the probe runs, and Cancel
    returns control (the result is discarded).
14. **Verdict colours and progress.** Verify a list: rows are
    coloured by verdict, the progress bar fills, and Pause /
    Resume / Stop are only enabled while a bulk run is active.
15. **Import summary.** Import a semicolon-delimited CSV with an
    "E-mail Address" header: the right column is used and the
    summary reports any rows that did not look like addresses.
16. **Port 25 blocked?** Only if your network blocks it: set
    SMTP port 587 + STARTTLS in Settings and verify one
    address again; the detail dialog must say TLS yes or no
    honestly, never claim TLS it did not negotiate.
17. **Trailing-dot address and clamped settings.** Import a
    list holding `a@example.com.` (with the dot): it must
    appear once, not twice, and a "com" TLD filter must show
    it. In Settings, type 9999 for SMTP timeout and save:
    the entry must then read 120, and the dialog must say
    the value was clamped.
18. **Hand-edited data file with a non-finite number.** Close
    the app, open `emailverifier_data.json` in a text editor,
    and change one setting to `Infinity` (for example
    `"smtp_timeout": Infinity`). Start the app again: the
    window must open, SMTP timeout must be back to its
    default (10), and a warning must name the setting.
    Repeat with the decimal setting (`"courtesy_delay":
    Infinity`): the window must open, courtesy delay must
    read 60.0 (the top of its 0.0-60.0 range, clamped, not
    the default), and a warning must name the setting.
    Restoring a backup with such a value in either setting
    must be refused with an error, and your current data
    must be untouched.
19. **Refused SMTP greeting.** Verify an address at a domain
    whose mail server refuses the connection at the greeting
    (or, if none is at hand, note the check as unrun rather
    than faking it). A 421 greeting must read Unknown with
    reason code `smtp_greeting_421` and a reason saying the
    server is temporarily unavailable and the address should
    be re-checked later; a 554 greeting must read Unknown
    with reason code `smtp_greeting_554` and a reason saying
    there is no SMTP service at that host. The two reasons
    must differ. The detail dialog must show the server's
    greeting text, and the exported CSV must carry it in the
    banner column.

## Sign-off

- Date / PC / Windows version:
- Probe sender used:
- Known-good verdict / Known-bad verdict:
- Any step that did not match:
