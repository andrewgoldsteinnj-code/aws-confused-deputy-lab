"""The 54 identity-policy cases used to compare the lab's evaluator with AWS's policy simulator.

Standard library only. Each case is one authorization question: policies, an action, a
resource and a request context. The comparison itself ran through the IAM
SimulateCustomPolicy API on Dec 25, 2026; see docs/aws-simulator-check.md for the method
and what it does not show. Account ids, bucket names and tags are fictional samples.
"""

def doc(*s): return {"Version": "2012-10-17", "Statement": list(s)}
def A(sid, action="s3:GetObject", res="arn:aws:s3:::b/*", eff="Allow", cond=None):
    s = {"Sid": sid, "Effect": eff, "Action": action, "Resource": res}
    if cond: s["Condition"] = cond
    return s
T = "arn:aws:iam::111111111111:role/reportbot/tenant-session"
VA = {"vulnerable": doc(A("AssumeAnyCustomerRole", "sts:AssumeRole", "*"), A("ReadWriteAllReports", ["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::reportbot-output/*")),
      "fixed": doc(A("OnlyStartTaggedTenantSession", ["sts:AssumeRole", "sts:TagSession"], T, cond={"Null": {"aws:RequestTag/tenant": "false"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tenant"]}}))}
OBJ = "arn:aws:s3:::b/k"
cases = []
def add(name, pols, action, res, ctx=None):
    cases.append(dict(name=name, policies=pols, action=action, resource=res, context=ctx or {}))
for m in ("vulnerable", "fixed"):
    va = VA[m]
    add(f"{m}/vendor-agent assume customer role", [va], "sts:AssumeRole", "arn:aws:iam::222222222222:role/alder-reader")
    add(f"{m}/vendor-agent assume tenant-session, tag set", [va], "sts:AssumeRole", T, {"aws:RequestTag/tenant": "alder", "aws:TagKeys": ["tenant"]})
    add(f"{m}/vendor-agent assume tenant-session, no tag", [va], "sts:AssumeRole", T)
    add(f"{m}/vendor-agent assume tenant-session, extra tag key", [va], "sts:AssumeRole", T, {"aws:RequestTag/tenant": "alder", "aws:TagKeys": ["tenant", "team"]})
    add(f"{m}/vendor-agent read reports", [va], "s3:GetObject", "arn:aws:s3:::reportbot-output/a.csv")
    add(f"{m}/vendor-agent write reports", [va], "s3:PutObject", "arn:aws:s3:::reportbot-output/a.csv")
    for t, bucket in (("alder-reader", "alder-books"), ("birch-reader", "birch-ledger")):
        pol = doc(A("ReadBooks", res=f"arn:aws:s3:::{bucket}/*"))
        add(f"{m}/{t} reads own bucket", [pol], "s3:GetObject", f"arn:aws:s3:::{bucket}/x")
        add(f"{m}/{t} reads other bucket", [pol], "s3:GetObject", "arn:aws:s3:::reportbot-output/x")
add("implicit deny", [doc(A("a", "s3:PutObject"))], "s3:GetObject", OBJ)
add("explicit deny beats allow", [doc(A("a"), A("d", eff="Deny"))], "s3:GetObject", OBJ)
add("action case-insensitive", [doc(A("a", "S3:getobject"))], "s3:GetObject", OBJ)
add("resource case-sensitive", [doc(A("a", res="arn:aws:s3:::B/K"))], "s3:GetObject", OBJ)
add("action wildcard", [doc(A("a", "s3:Get*"))], "s3:GetObject", OBJ)
add("question mark wildcard", [doc(A("a", res="arn:aws:s3:::b/?"))], "s3:GetObject", OBJ)
add("question mark needs one char", [doc(A("a", res="arn:aws:s3:::b/?"))], "s3:GetObject", "arn:aws:s3:::b/kk")
add("bracket is literal in resource", [doc(A("a", res="arn:aws:s3:::b/[k]"))], "s3:GetObject", OBJ)
PV = "arn:aws:s3:::${aws:PrincipalTag/tenant}-data/*"
add("principal tag variable in resource, match", [doc(A("a", res=PV))], "s3:GetObject", "arn:aws:s3:::alder-data/x", {"aws:PrincipalTag/tenant": "alder"})
add("principal tag variable in resource, other tenant", [doc(A("a", res=PV))], "s3:GetObject", "arn:aws:s3:::birch-data/x", {"aws:PrincipalTag/tenant": "alder"})
add("principal tag variable unresolved", [doc(A("a", res=PV))], "s3:GetObject", "arn:aws:s3:::alder-data/x")
def C(op, key, val): return [doc(A("a", cond={op: {key: val}}))]
PT = "aws:PrincipalTag/tenant"
add("StringEquals match", C("StringEquals", PT, "alder"), "s3:GetObject", OBJ, {PT: "alder"})
add("StringEquals missing key", C("StringEquals", PT, "alder"), "s3:GetObject", OBJ)
add("StringNotEquals missing key", C("StringNotEquals", PT, "alder"), "s3:GetObject", OBJ)
add("StringNotEquals other value", C("StringNotEquals", PT, "alder"), "s3:GetObject", OBJ, {PT: "birch"})
add("StringEqualsIfExists missing key", C("StringEqualsIfExists", PT, "alder"), "s3:GetObject", OBJ)
add("StringLike", C("StringLike", PT, "al*"), "s3:GetObject", OBJ, {PT: "alder"})
add("StringNotLike match", C("StringNotLike", PT, "al*"), "s3:GetObject", OBJ, {PT: "alder"})
SA = "arn:aws:bedrock:us-east-1:111111111111:agent/*"
add("ArnLike", C("ArnLike", "aws:SourceArn", SA), "s3:GetObject", OBJ, {"aws:SourceArn": "arn:aws:bedrock:us-east-1:111111111111:agent/AG1"})
add("ArnLike other account", C("ArnLike", "aws:SourceArn", SA), "s3:GetObject", OBJ, {"aws:SourceArn": "arn:aws:bedrock:us-east-1:999999999999:agent/AG1"})
RT = "aws:RequestTag/tenant"
add("Null false, key set", C("Null", RT, "false"), "s3:GetObject", OBJ, {RT: "x"})
add("Null false, key absent", C("Null", RT, "false"), "s3:GetObject", OBJ)
add("Null true, key absent", C("Null", RT, "true"), "s3:GetObject", OBJ)
ST = "aws:SecureTransport"
add("Bool true", C("Bool", ST, "true"), "s3:GetObject", OBJ, {ST: "true"})
add("Bool false value", C("Bool", ST, "true"), "s3:GetObject", OBJ, {ST: "false"})
TK = "aws:TagKeys"
add("ForAllValues ok", C("ForAllValues:StringEquals", TK, ["tenant"]), "s3:GetObject", OBJ, {TK: ["tenant"]})
add("ForAllValues extra key", C("ForAllValues:StringEquals", TK, ["tenant"]), "s3:GetObject", OBJ, {TK: ["tenant", "x"]})
add("ForAllValues key absent", C("ForAllValues:StringEquals", TK, ["tenant"]), "s3:GetObject", OBJ)
add("ForAnyValue match", C("ForAnyValue:StringEquals", TK, ["tenant"]), "s3:GetObject", OBJ, {TK: ["tenant", "x"]})
add("ForAnyValue key absent", C("ForAnyValue:StringEquals", TK, ["tenant"]), "s3:GetObject", OBJ)
add("two conditions both needed", [doc(A("a", cond={"StringEquals": {PT: "alder"}, "Bool": {ST: "true"}}))], "s3:GetObject", OBJ, {PT: "alder", ST: "false"})
DC = [doc(A("a"), A("d", eff="Deny", cond={"Bool": {ST: "false"}}))]
add("deny with condition not met", DC, "s3:GetObject", OBJ, {ST: "true"})
add("deny with condition met", DC, "s3:GetObject", OBJ, {ST: "false"})
add("dollar-star escape", [doc(A("a", res="arn:aws:s3:::b/${*}"))], "s3:GetObject", "arn:aws:s3:::b/*")
