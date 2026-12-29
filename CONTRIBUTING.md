# Contributing

Bug reports and pull requests are welcome.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python3 -m pytest -q
python3 -m ruff check src tests scripts
```

- Add a test that fails without your change.
- A new rule needs a rule id, a remediation sentence, a sample or test case, and a
  refreshed `docs/RULES.md` (`python3 scripts/render_rules_doc.py`).
- Never add real package files, connection strings or passwords. Samples are synthetic.
- The tool never executes a package, opens a connection or writes to its input.
