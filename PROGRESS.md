# Progress

## Session 1 (Dec 6, 2026): v0.1
- Policy evaluator for the IAM subset the lab needs, with unit tests per rule.
- In-memory IAM roles, STS AssumeRole (with external ID and session tags), service AssumeRole (with source account and ARN), S3 get/put, CloudTrail-style log.
- ReportBot scenario: scripted model, vulnerable and fixed broker, sample tenants.
- Attacks A1 to A5 and normal flows N1 to N3; vulnerable and fixed IAM JSON.
- Ablation tests showing which control stops which attack.
- moto check written up in docs/emulator-check.md.
- 80 tests pass locally. CI not set up (GitHub Actions billing is blocked).
