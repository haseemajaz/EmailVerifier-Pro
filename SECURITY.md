# Security Policy

EmailVerifier Pro by Tetra Technology is a local desktop app: it
verifies addresses with syntax checks, DNS lookups and SMTP
handshake probes, and stores everything locally in
`emailverifier_data.json` next to the app. **It never sends an
email** — there is no send path in the code.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this
repository (Security tab → Report a vulnerability) rather than a
public issue. Do not include real contact lists or your
`emailverifier_data.json` in any report.

## Handling your data

- `emailverifier_data.json`, backups, and exported CSVs contain
  the email addresses you verified. **Never share or upload these
  files** unless you mean to share the list itself.
- The app holds no passwords, API keys or credentials of any kind.
  The probe sender is a plain email address you configure.
- SMTP probes connect to public MX hosts on port 25 and send only
  HELO, MAIL FROM, RCPT TO and QUIT. No message content exists to
  leak, because no message is ever composed.

## Supported versions

Only the latest release is supported. Verifying lists you do not
own or have no consent to contact is out of scope and unsupported.
