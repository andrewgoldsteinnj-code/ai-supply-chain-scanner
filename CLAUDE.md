# AI supply-chain scanner: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, rules, data or client details from any company or college. Names in samples are fictional.
- No secrets ever. Never commit keys, tokens or .env files. The scanner never prints a secret value.
- The scanner reads files only. It must never unpickle, import, execute or run anything from the folder it scans. A test enforces it.
- Never commit a pickle file. Build samples at run time (`scanner/demo.py`).
- Standard library only. Ask Andrew before adding a dependency or anything that costs money.
- Every rule needs a test that triggers it, a safe case that does not, and a row in the README.
- Plain writing: no em dashes, no filler. A test checks the em dash rule.
- The README says it was built with Claude Code and reviewed by Andrew Goldstein, and lists known limits.
- Andrew reviews and merges every change. Small and done beats big. New ideas go in NEXT.md.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- Tests must pass before finishing: `python -m pytest -q`.
- Before every push or PR, run `scripts/check.sh` and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it.
- Dev tools: `pip install -r requirements-dev.txt`.
