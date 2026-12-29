# AWS confused-deputy lab: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, configs or client details from any company or college. Accounts, companies, buckets and external IDs are fictional samples and labelled as samples.
- No secrets ever. Never commit keys, tokens or .env files.
- Nothing touches a real AWS account unless Andrew says so in the thread. The lab runs locally by default.
- Honest labels: the evaluator is "a model of AWS" until a real-account check is done. The README lists known limits and says it was built with Claude Code and reviewed by Andrew Goldstein.
- Standard library only at runtime. Ask Andrew before adding any dependency or anything that costs money.
- Small and done beats big. New ideas go in NEXT.md.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- Tests must pass before finishing (a Stop hook runs `pytest -q`).
- Dev tools: `pip install -r requirements-dev.txt`. Run the lab: `python -m lab`.
- Before every push or PR, run `scripts/check.sh` (tests, secret scan, dependency scan, Semgrep, the same checks CI runs) and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it. `scripts/check.sh --install-hook` runs it on every push.
