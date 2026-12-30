# Next

- Check the fixed policies against real AWS in a sandbox account (needs Andrew's OK first; IAM has no charge, the S3 objects are a few KB). Steps: create the roles from `policies/fixed/`, run A2 and A4 with the AWS CLI, compare with the lab's output. Until then the README says "model of AWS".
- Terraform for the same roles, so the real-AWS check is one `apply` and one `destroy`.
- A Sigma rule for the denied `AssumeRole` pattern (wrong external ID into a customer reader role), to feed the Sigma detections item.
- Add the CI workflow from appsec-pipeline once Actions billing is sorted.
- A short replay page or diagram of the five attacks for the portfolio site.
- Map each control to OWASP Agentic Top 10 and NIST 800-53 (AC-6, AC-4) once the agent security standard exists. Not checked yet, so not in the README.
- Extend the AWS comparison to trust policies and cross-account AssumeRole with real roles in a sandbox account (the simulator check on Dec 25 covered identity policies only). Save the raw simulator output per case next time.
- Fix the three evaluator differences found while writing the browser page (negated operators inside `ForAllValues:` and `ForAnyValue:`, `${*}` as a literal `*`, and an `Effect` other than `Allow` or `Deny` being an error). Add a case for each to the simulator comparison, then change `lab/policy.py` and `web/lab.js` together. The comparison test will show if the copy is left behind.
- Let the page take a policy edit that is not one of the six controls, behind a validator that refuses everything the evaluator refuses.
- A text box on the page for the scripted model, so a reader can write their own injected document.
- Show the weak setup's trust policy next to the fixed one on the page.
