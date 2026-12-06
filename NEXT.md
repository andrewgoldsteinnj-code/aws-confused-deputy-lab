# Next

- Check the fixed policies against real AWS in a sandbox account (needs Andrew's OK first; IAM has no charge, the S3 objects are a few KB). Steps: create the roles from `policies/fixed/`, run A2 and A4 with the AWS CLI, compare with the lab's output. Until then the README says "model of AWS".
- Terraform for the same roles, so the real-AWS check is one `apply` and one `destroy`.
- A Sigma rule for the denied `AssumeRole` pattern (wrong external ID into a customer reader role), to feed the Sigma detections item.
- Add the CI workflow from appsec-pipeline once Actions billing is sorted.
- A short replay page or diagram of the five attacks for the portfolio site.
- Map each control to OWASP Agentic Top 10 and NIST 800-53 (AC-6, AC-4) once the agent security standard exists. Not checked yet, so not in the README.
