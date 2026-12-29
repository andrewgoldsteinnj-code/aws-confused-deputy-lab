# Security

This repo holds a small standard-library model of AWS IAM, a scripted stand-in for an AI agent, sample policies and tests. It runs locally and doesn't connect to AWS or any other service. The accounts, buckets and external IDs in it are fictional samples.

## Reporting a problem
Please don't open a public issue for a security problem. Use GitHub's "Report a vulnerability" button on the Security tab. If the button isn't there, open an issue that says only that you have a security report, with no details, and the owner will reply with a way to send it.

If you think the evaluator gets an IAM rule wrong, that is a correctness bug rather than a security report: open a normal issue with the policy and the request. The README says the evaluator is a model of AWS, not AWS.

## What CI blocks
The scans run from the shared [appsec-pipeline](https://github.com/andrewgoldsteinnj-code/appsec-pipeline) workflow, pinned to a commit (DECISIONS D10). `scripts/check.sh` runs the same stages on a developer machine.
- A secret in any commit (gitleaks, full history).
- A high or critical finding with a fixed release in `requirements-dev.txt` (OSV-Scanner).
- A Semgrep finding rated ERROR, HIGH or CRITICAL, or a Semgrep scan that fails.
- A failed test (pytest).

## Adding a dependency
Ask Andrew first (CLAUDE.md). The lab stays standard library only at runtime (DECISIONS D3).
