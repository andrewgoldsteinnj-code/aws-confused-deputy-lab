# Progress

## Session 1 (Dec 6, 2026): v0.1
- Policy evaluator for the IAM subset the lab needs, with unit tests per rule.
- In-memory IAM roles, STS AssumeRole (with external ID and session tags), service AssumeRole (with source account and ARN), S3 get/put, CloudTrail-style log.
- ReportBot scenario: scripted model, vulnerable and fixed broker, sample tenants.
- Attacks A1 to A5 and normal flows N1 to N3; vulnerable and fixed IAM JSON.
- Ablation tests showing which control stops which attack.
- moto check written up in docs/emulator-check.md.
- 80 tests pass locally. CI not set up (GitHub Actions billing is blocked).

## 2026-12-07: recorded demo (D8)
- Added `demo/`: a video of about 2 minutes 10 seconds (synthetic voice, closed captions, a second copy with captions burned in) and a click-through page. It shows the weak trust policy, attack A2 leaking in the vulnerable setup, the fixed trust policy, the same attack refused, and the full table of five attacks and three normal flows. 80 tests passed during the recording run. Labelled as a model of AWS.

## 2026-12-16: portfolio wording cleanup
- Removed an approval note from the README limits.

## 2026-12-25: evaluator compared with AWS's policy simulator
- 54 identity-policy cases, 54 of 54 agree (docs/aws-simulator-check.md, DECISIONS D9). Added `docs/aws-check/` and `tests/test_aws_check_cases.py`. README limit reworded; label stays "a model of AWS".

## 2026-12-29: wording in D1
- `DECISIONS.md` D1 had one sentence about who might link to the repo. It now says "that is easy to link to". No code, test or result changed.

## 2026-12-29: CI and baseline files
- Added `.github/workflows/ci.yml` (tests plus the shared appsec pipeline, pinned), `scripts/check.sh` and `.appsec-check.env`, SECURITY.md, CODEOWNERS, Dependabot config and a PR template, with `tests/test_repo_hygiene.py` (DECISIONS D10).
- `CLAUDE.md` says to run `scripts/check.sh` before every push or PR. README Run it and Layout mention the script.
- Fixed bare `pytest` failing on a clean checkout (`No module named 'lab'`): `pyproject.toml` now sets `pythonpath`. `python -m pytest` already worked.
- No change to the evaluator, attacks, policies or results.

## 2026-12-29: progress log wording
- Reworded the entry above so it no longer quotes the old D1 sentence. No code, test or result changed.

## 2026-12-30: browser page, take out one control (D11)
- Added `web/`: a static page that opens on the fixed setup. You take out one of six controls, or pick a preset, and it reruns A1 to A5 and N1 to N3. It shows which attacks get through, the cloud log, which control to put back, and the policy file diffs. Files: the page, `web/lab.js` (a JavaScript copy of the lab), `web/explain.js`, `web/controls.json`, and `web/data.js` (made by `scripts/make_web_data.py`).
- Tests: `tests/test_web_parity.py` (Python and the copy agree on 24,541 generated inputs), `tests/test_web_controls.py` (all 64 combinations of the controls), `tests/test_web_page.py` (security policy, banned calls, labels, hints and diffs), `tests/test_web_mutations.py`. `scripts/mutate_web_copy.py` makes 49 deliberate mistakes in a copy of `lab.js`. 48 are caught and the other cannot change an answer.
- Looked at in headless Chromium at 1280 and 390 pixels wide: no console errors, no sideways scrolling, no request outside the page's own folder. Not read through by a person yet.
- Found while porting and not fixed: three evaluator behaviours that differ from the IAM docs (README limits, NEXT.md).
- CODEOWNERS and the hygiene test now cover `/web/`. No change to the evaluator, the attacks, the policies or the results.
