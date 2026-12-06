# Emulator check: does moto enforce sts:ExternalId?

Run on Dec 6, 2026 with moto 5.2.6 and boto3 in a throwaway virtualenv. moto is
not a dependency of this repo.

```python
import json, boto3
from moto import mock_aws

@mock_aws
def run():
    iam = boto3.client("iam", region_name="us-east-1")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": "right"}}}]}
    r = iam.create_role(RoleName="t", AssumeRolePolicyDocument=json.dumps(trust))
    sts = boto3.client("sts", region_name="us-east-1")
    for ext in (None, "wrong"):
        kw = {"ExternalId": ext} if ext else {}
        try:
            sts.assume_role(RoleArn=r["Role"]["Arn"], RoleSessionName="sess", **kw)
            print("external id", ext, "-> ALLOWED")
        except Exception as e:
            print("external id", ext, "-> denied", e)

run()
```

Output:

```
external id None -> ALLOWED
external id wrong -> ALLOWED
```

Real AWS would deny both. That is why the lab uses its own evaluator.
