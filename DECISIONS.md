# Decisions

## D1: separate private repo (Dec 6, chosen by Andrew)
Picked on a decision card over a folder in agent-mcp-hardened or agent-identity-lab. One small repo tells one story that is easy to link to, and the hardened MCP repo had an open v0.1 PR from another thread.

## D2: own policy evaluator instead of an emulator (Dec 6)
The lab must run with no AWS account and no cost. moto 5.2.6 allowed `AssumeRole` with a missing or wrong external ID (docs/emulator-check.md), so it cannot show the fix. LocalStack's IAM enforcement is a paid feature per its docs. The evaluator models only what the attacks need and raises on any operator it does not model, so a policy can't silently pass for the wrong reason.

## D3: standard library only (Dec 6)
No runtime dependencies. pytest is the only dev tool, pinned to the same version as the other portfolio repos.

## D4: scripted stand-in model, scripted to be fooled (Dec 6)
Same pattern as Identity Lab D10. A regex "model" copies any role ARN, bucket or report path it reads into tool calls. That makes the attacks deterministic, so the tests prove that the broker and IAM stop them, not that a model happened to refuse.

## D5: two layers on every cross-tenant path (Dec 6)
The fixed tenant trust policy requires both the vendor-chosen external ID and `aws:PrincipalTag/tenant`. External IDs are not secrets, so the tag check covers the leaked-ID case (A4). The tag check depends on the broker setting the tag from the signed-in tenant, so the external ID covers a broker bug. Ablation tests take each one out to show what the other still blocks.

## D6: read_report passes the model's path through in fixed mode (Dec 6)
On purpose. If the broker filtered paths, the tests would show app code stopping A3, not IAM. Passing it through shows the session-tag policy doing the work. A real service would do both.

## D7: Bedrock service role as the cross-service example (Dec 6)
It is an AI agent service and AWS publishes a confused deputy page for it with `aws:SourceAccount` and `aws:SourceArn`. The lab's model of the service is simpler than the real one; README "Known limits" says so.

## D8: recorded demo with a synthetic voice (2026-12-07)
`demo/` holds a captioned video and a click-through page. The terminal in the video replays `demo/build/session.json`, written by `demo/build/capture.py` from a real run of the lab; the recorder stops if the file no longer matches what the narration says. The video is labelled as a model of AWS, as the README is. The voice is Kokoro-82M (Apache-2.0), run on the developer machine by `demo/build/narrate.py`. Andrew approved it for the demos on Dec 7 although VETTED.md in gamejam-vetted has no approved row yet; the script refuses any model or voice file whose SHA-256 differs from the vetting report and loads safetensors only (see D9 in ai-governance-workbench). The demo page has its own security policy (no network, no storage, no third-party scripts).

## D9: first check against AWS's policy simulator (Dec 25, 2026)
The evaluator's identity-policy answers were compared with IAM `SimulateCustomPolicy` on 54 cases and matched on all 54. The README label stays "a model of AWS" because the simulator is not a real request and trust policies were not covered. The simulator's per-case output was not saved, so the committed decisions file is the evaluator's, pinned by a test. The script used boto3 and is not committed, to keep the repo standard-library only.

## D10: CI, a local check script and the baseline files (Dec 29)
The repo had tests and nothing else: no CI, no local check script, no security policy, code owners, Dependabot config or PR template. These are copied from ai-vendor-risk and adapted. CI runs `pytest` and calls the shared appsec workflow in appsec-pipeline, pinned to a full commit (gitleaks, OSV-Scanner, Semgrep, SBOM). The test command is plain `pytest` because `pyproject.toml` already adds `-q`, and a second `-q` hides the summary line. Semgrep includes the javascript pack for the replay page in `demo/`. `scripts/check.sh` is the rendered copy from appsec-pipeline, with `.appsec-check.env` for the settings. CODEOWNERS also covers `lab/` and `policies/`, the code that decides what the model allows. One fix came out of the first run of `scripts/check.sh`: bare `pytest` failed with `No module named 'lab'` on a clean checkout, because only `python -m pytest` puts the repo root on the path, and the README and the Stop hook run bare `pytest`. `pyproject.toml` now sets `pythonpath = ["."]`. Nothing here changes the evaluator, the attacks or the README label "a model of AWS". `tests/test_repo_hygiene.py` checks the pins, the read-only token, CODEOWNERS, Dependabot, the security policy, the check script and the pinned shared pipeline call.
