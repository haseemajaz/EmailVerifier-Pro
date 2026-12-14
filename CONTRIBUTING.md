# Contributing to EmailVerifier Pro

EmailVerifier Pro by Tetra Technology is a single-file Python 3.9+
Tkinter app, standard library only — no pip installs, ever.

## Ground rules

- **Stdlib only, Python 3.9+ syntax.** No new dependencies.
  No dnspython, no requests, no third-party DNS or SMTP library.
- **Never send real email in tests.** The app has no send path;
  tests use SMTP/DNS fakes, as the existing tests do. Never point
  a test at a real MX.
- **Never claim a live verification succeeded if it was not run.**
  Unknown stays Unknown; a probe that was not run is not a result.
- **Safety gates stay:** no sending, no tracking, no execution
  path, no credential handling. Features that hammer mail servers
  or verify lists the user does not own will not be merged.
- Data schema changes must load the previous version's data and
  ship with a migration test.

## Running the checks

```bash
python -m py_compile emailverifier-pro.py
python -m unittest discover -s tests -v
python -m ruff check emailverifier-pro.py tests/   # if ruff installed
xvfb-run -a python3 tests/gui_smoke.py             # Linux GUI smoke
```

CI runs Ubuntu/Windows/macOS × Python 3.9/3.12/3.13/3.14,
ruff (bug-catching subsets in `pyproject.toml`), and GUI smoke on
both Ubuntu (xvfb) and Windows.

## Pull requests

Keep changes focused, add a regression test per bug fix, update
the changelog for user-visible changes, and fill in the PR
template. GUI changes should be checked at 900×600 in both light
and dark themes.
