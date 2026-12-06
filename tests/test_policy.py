"""Unit tests for the evaluator's IAM semantics. Each case cites the behaviour it models."""

import pytest

from lab.policy import Request, evaluate

V = "2012-10-17"


def doc(*stmts):
    return {"Version": V, "Statement": list(stmts)}


def allow(action="s3:GetObject", resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def req(action="s3:GetObject", resource="arn:aws:s3:::b/k", ctx=None, principal="arn:aws:sts::111111111111:assumed-role/r/s"):
    return Request(action, resource, principal, "AWS", ctx or {})


def test_implicit_deny_by_default():
    assert evaluate([doc()], req()).effect == "ImplicitDeny"


def test_explicit_deny_beats_allow():
    d = evaluate([doc(allow(), {"Effect": "Deny", "Action": "s3:*", "Resource": "*"})], req())
    assert d.effect == "ExplicitDeny"


def test_action_match_is_case_insensitive_resource_is_not():
    assert evaluate([doc(allow("S3:getobject", "arn:aws:s3:::b/*"))], req()).allowed
    assert not evaluate([doc(allow("s3:GetObject", "arn:aws:s3:::B/*"))], req()).allowed


def test_principal_tag_variable_in_resource():
    p = [doc(allow(resource="arn:aws:s3:::out/${aws:PrincipalTag/tenant}/*"))]
    assert evaluate(p, req(resource="arn:aws:s3:::out/birch/x", ctx={"aws:PrincipalTag/tenant": "birch"})).allowed
    assert not evaluate(p, req(resource="arn:aws:s3:::out/alder/x", ctx={"aws:PrincipalTag/tenant": "birch"})).allowed


def test_unresolved_variable_matches_nothing():
    p = [doc(allow(resource="arn:aws:s3:::out/${aws:PrincipalTag/tenant}/*"))]
    assert not evaluate(p, req(resource="arn:aws:s3:::out/${aws:PrincipalTag/tenant}/x")).allowed


def test_string_equals_missing_key_fails_and_negated_passes():
    pos = [doc(allow(Condition={"StringEquals": {"sts:ExternalId": "x"}}))]
    neg = [doc(allow(Condition={"StringNotEquals": {"sts:ExternalId": "x"}}))]
    assert not evaluate(pos, req()).allowed
    assert evaluate(neg, req()).allowed


def test_if_exists_passes_when_key_missing():
    p = [doc(allow(Condition={"StringEqualsIfExists": {"aws:PrincipalTag/tenant": "a"}}))]
    assert evaluate(p, req()).allowed
    assert not evaluate(p, req(ctx={"aws:PrincipalTag/tenant": "b"})).allowed


def test_values_or_keys_and():
    p = [doc(allow(Condition={"StringEquals": {"k1": ["a", "b"], "k2": "c"}}))]
    assert evaluate(p, req(ctx={"k1": "b", "k2": "c"})).allowed
    assert not evaluate(p, req(ctx={"k1": "b", "k2": "x"})).allowed


def test_for_all_values_is_true_when_key_absent():
    # The well-known gotcha: ForAllValues over an empty set is true. Pair it with Null.
    p = [doc(allow(Condition={"ForAllValues:StringEquals": {"aws:TagKeys": ["tenant"]}}))]
    assert evaluate(p, req()).allowed
    assert evaluate(p, req(ctx={"aws:TagKeys": ["tenant"]})).allowed
    assert not evaluate(p, req(ctx={"aws:TagKeys": ["tenant", "admin"]})).allowed


def test_null_operator():
    p = [doc(allow(Condition={"Null": {"sts:ExternalId": "false"}}))]
    assert not evaluate(p, req()).allowed
    assert evaluate(p, req(ctx={"sts:ExternalId": "x"})).allowed


def test_arn_like_wildcards_per_segment():
    p = [doc(allow(Condition={"ArnLike": {"aws:SourceArn": "arn:aws:bedrock:us-east-1:111111111111:agent/*"}}))]
    assert evaluate(p, req(ctx={"aws:SourceArn": "arn:aws:bedrock:us-east-1:111111111111:agent/A1"})).allowed
    assert not evaluate(p, req(ctx={"aws:SourceArn": "arn:aws:bedrock:us-east-1:444444444444:agent/A1"})).allowed


def test_trust_root_principal_matches_any_principal_in_account():
    t = {"Version": V, "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "sts:AssumeRole"}]}
    assert evaluate([t], req("sts:AssumeRole", "x"), kind="trust").allowed
    other = Request("sts:AssumeRole", "x", "arn:aws:sts::333333333333:assumed-role/r/s", "AWS", {})
    assert not evaluate([t], other, kind="trust").allowed


def test_trust_role_principal_matches_by_principal_arn():
    t = {"Version": V, "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:role/p/r"}, "Action": "sts:AssumeRole"}]}
    r = req("sts:AssumeRole", "x", ctx={"aws:PrincipalArn": "arn:aws:iam::111111111111:role/p/r"})
    assert evaluate([t], r, kind="trust").allowed
    r2 = req("sts:AssumeRole", "x", ctx={"aws:PrincipalArn": "arn:aws:iam::111111111111:role/other"})
    assert not evaluate([t], r2, kind="trust").allowed


def test_service_principal():
    t = {"Version": V, "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    assert evaluate([t], Request("sts:AssumeRole", "x", "bedrock.amazonaws.com", "Service", {}), kind="trust").allowed
    assert not evaluate([t], Request("sts:AssumeRole", "x", "ec2.amazonaws.com", "Service", {}), kind="trust").allowed


def test_unsupported_operator_fails_loudly():
    p = [doc(allow(Condition={"NumericLessThan": {"k": "1"}}))]
    with pytest.raises(ValueError):
        evaluate(p, req(ctx={"k": "0"}))
