## What changed

## Why

## Checks

- [ ] `python -m unittest discover -s tests` green (mock SMTP only, no real email)
- [ ] `python -m ruff check emailverifier-pro.py tests/` clean
- [ ] GUI checked at 980x640, light + dark (if UI changed)
- [ ] Previous version's data still loads (if schema/data changed)
- [ ] Changelog updated (if user-visible)
- [ ] No send path, paid API, or server-side component added
