# Evaluator check against AWS's policy simulator (Dec 25, 2026)

**Result: the lab's evaluator and AWS gave the same decision on 54 of 54 identity-policy cases.** This is a first check, and a narrow one. The README still says "a model of AWS", because no request was made against a real resource.

## What was run
- API: IAM `SimulateCustomPolicy`, region us-east-1, from a session on the project owner's AWS account (read-only; it creates nothing and has no charge). The account's own policies play no part, since the policies under test are passed in.
- Cases: 54, listed in [aws-check/cases.py](aws-check/cases.py). Twenty use the lab's own identity policies (vendor agent and the two tenant readers) in vulnerable and fixed mode. The other 34 probe each evaluator feature: explicit deny over allow, implicit deny, case rules for actions and resources, `*` `?` and `[` in resources, the `${*}` escape, `${aws:PrincipalTag/...}` variables (resolved and not), StringEquals, StringNotEquals, StringLike, StringNotLike, ArnLike, Null, Bool, the IfExists suffix, ForAllValues and ForAnyValue (including a missing key), and a deny with a condition.
- Decisions compared: allowed, explicit deny, implicit deny. All three appeared in the cases.
- Account ids, buckets and tags in the cases are the lab's fictional samples.

## What the saved file is
[aws-check/decisions-2026-12-25.json](aws-check/decisions-2026-12-25.json) holds the evaluator's decision for each case. The run reported 54 of 54 equal to AWS's, but I did not save the simulator's raw output per case, so the file is the evaluator's answers, not a copy of AWS's. `tests/test_aws_check_cases.py` fails if the evaluator ever changes on one of these cases, which is the cue to re-run the comparison.

## What this does not show
- It is the simulator, not a real request. Real services add their own checks, and the simulator takes the context values I give it. I chose those values to match the lab's, so a real call could carry different keys.
- Identity policies only. Trust policies (the confused-deputy part), the `Principal` element, cross-account `AssumeRole`, session tags set by a real broker, the Bedrock service path, permission boundaries, SCPs and resource policies were not tested.
- One AWS account, one day. AWS can change behavior.
- It does not test the attacks or the fixes end to end. NEXT.md still lists the sandbox-account check.

## To repeat
Pass each case's policies, action, resource and context entries to `iam:SimulateCustomPolicy` (string lists for `aws:TagKeys`, boolean for `aws:SecureTransport`) and compare `EvalDecision` with the saved decisions. The script used boto3, which is not a dependency of this repo, so it is not committed.
