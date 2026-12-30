"""The in-browser lab (web/) matches the Python it copies (DECISIONS D11).

web/lab.js is a copy, so it can drift. These tests run the real Python (the wildcard matcher,
the policy evaluator, the scripted model, and all eight flows with every combination of the six
controls taken out) and the JavaScript on the same inputs, and fail on any difference. The inputs
are reproducible: fixed seeds, no clock, no network. Needs node (v18 or later).
"""
from __future__ import annotations

import ast
import copy
import dataclasses
import inspect
import json
import os
import random
import subprocess
from collections import Counter

import pytest

from lab import policy, world
from lab.agent import ScriptedModel
from lab.cloud import AccessDenied
from tests import web_support as ws
from tests.web_support import CONTROL_IDS, NODE, POLICIES, ROOT, WEB, run_flows

needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def test_node_is_there_when_the_tests_run_in_ci():
    """Without node the comparison is skipped. On a CI runner that must be a failure, not a quiet skip."""
    if os.environ.get("CI"):
        assert NODE, "node is missing on the CI runner, so the comparison with the Python lab did not run"


# ---- wildcards ---------------------------------------------------------------------------

def derive(pattern, rng):
    """A value a wildcard pattern probably matches."""
    out = []
    for ch in pattern:
        if ch == "*":
            out.append("".join(rng.choice("abAB/:\n") for _ in range(rng.randint(0, 3))))
        elif ch == "?":
            out.append(rng.choice("abAB/:[*\n"))
        else:
            out.append(ch)
    return "".join(out)


def wild_cases():
    rng = random.Random(1)
    alphabet = "abAB01.:/-_ *?[]!\\\n"
    cases = []
    for _ in range(6000):
        pattern = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 9)))
        if rng.random() < 0.6:
            value = derive(pattern, rng)
            if rng.random() < 0.3 and value:
                i = rng.randrange(len(value))
                value = value[:i] + rng.choice(alphabet) + value[i + 1:]
        else:
            value = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 9)))
        case = rng.random() < 0.5
        cases.append({"pattern": pattern, "value": value, "case": case, "expect": policy._wild(pattern, value, case=case)})
    for pattern, value in [("", ""), ("*", ""), ("?", ""), ("a*b*c", "aXbYc"), ("a*b*c", "abc"), ("a*b*c", "acb"), ("**", "x"),
                           ("[a]", "[a]"), ("[a]", "a"), ("[", "["), ("a[b", "a[b"), ("[!a]", "[!a]"), ("[!a]", "b"), ("\\*", "\\x"),
                           ("a?c", "a\nc"), ("*", "a\nb"), ("ARN:*", "arn:x"), ("sts:*", "STS:AssumeRole")]:
        for case in (True, False):
            cases.append({"pattern": pattern, "value": value, "case": case, "expect": policy._wild(pattern, value, case=case)})
    return cases


# ---- the policy evaluator ----------------------------------------------------------------------

REQ_ACTIONS = ["sts:AssumeRole", "sts:TagSession", "s3:GetObject", "s3:PutObject", "iam:PassRole", "STS:assumerole"]
REQ_RESOURCES = [
    "arn:aws:s3:::reportbot-output/alder/q4-summary.json", "arn:aws:s3:::reportbot-output/birch/q4-summary.json",
    "arn:aws:s3:::alder-books/ledger.csv", "arn:aws:iam::222222222222:role/ReportBotReader",
    "arn:aws:iam::111111111111:role/reportbot/tenant-session", "arn:aws:s3:::a[b]c/x", "arn:aws:s3:::reportbot-output/*",
    "arn:aws:s3:::reportbot-output/alder/", "arn:aws:s3:::reportbot-output/?", "*",
]
SESSION_ARNS = [
    "arn:aws:sts::333333333333:assumed-role/tenant-session/tenant-birch",
    "arn:aws:sts::111111111111:assumed-role/reportbot-agent/reportbot-host",
    "arn:aws:sts::444444444444:assumed-role/x/y", "arn:aws:iam::111111111111:role/reportbot-agent", "", "x",
    "arn:aws:sts::11111111111:assumed-role/x/y", "arn:aws:sts::111111111111:assumed-role/x/y",
]
SERVICES = ["bedrock.amazonaws.com", "ec2.amazonaws.com", "x.bedrock.amazonaws.com", "bedrock.amazonaws.com.example.test"]
ROLE_ARNS = ["arn:aws:iam::111111111111:role/reportbot/tenant-session", "arn:aws:iam::111111111111:role/reportbot-agent",
             "arn:aws:iam::333333333333:role/other"]
TAG_KEY_LISTS = [["tenant"], ["tenant", "admin"], [], ["Tenant"], ["a'b"], ['say "x"'], ["it's", 'say "x"'], ["both ' and \""],
                 ["back\\slash"], ["tab\there"], ["new\nline"], ["\x01"], ["\x7f"]]
CONTEXT_POOLS = {
    "sts:ExternalId": ["rb-ext-alder-4b7e2c", "rb-ext-birch-9d1a05", "", "x"],
    "aws:PrincipalTag/tenant": ["alder", "birch", "Alder", ""],
    "aws:PrincipalTag/Tenant": ["alder", "birch"],
    "aws:RequestTag/tenant": ["alder", "birch", "mallory"],
    "aws:TagKeys": TAG_KEY_LISTS,
    "aws:SourceAccount": ["111111111111", "444444444444"],
    "aws:SourceArn": ["arn:aws:bedrock:us-east-1:111111111111:agent/REPORTBOTAGENT", "arn:aws:bedrock:us-east-1:444444444444:agent/OUTSIDERAGENT",
                      "arn:aws:bedrock:us-east-1:111111111111", "a:b:c:d:e:f:g", "arn:aws:bedrock:us-east-1:111111111111:agent/a:b"],
    "aws:PrincipalAccount": ["333333333333", "111111111111"],
    "aws:PrincipalArn": ROLE_ARNS,
    "aws:SecureTransport": ["true", "false", "True"],
}
SPELLINGS = ["aws:principaltag/tenant", "AWS:PRINCIPALTAG/TENANT", "aws:sourceaccount", "STS:EXTERNALID"]
OPS = [
    "StringEquals", "StringNotEquals", "StringLike", "StringNotLike", "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike",
    "Null", "Bool", "StringEqualsIfExists", "StringLikeIfExists", "ArnLikeIfExists", "BoolIfExists", "NullIfExists",
    "ForAllValues:StringEquals", "ForAnyValue:StringEquals", "ForAllValues:StringLike", "ForAnyValue:StringLike",
    "ForAllValues:StringNotEquals", "ForAnyValue:StringNotLike", "ForAllValues:ArnLike", "ForAnyValue:ArnNotLike",
    "ForAllValues:Null", "ForAnyValue:Bool", "ForAllValues:StringEqualsIfExists", "StringEquals", "StringEquals", "ArnLike",
    "StringLike", "StringNotEquals", "ArnEquals", "StringEquals", "ArnLike", "StringLike", "StringEquals", "ArnLike",
    "NumericEquals", "DateLessThan", "StringEqualsIgnoreCase", "IpAddress",
]
PRINCIPALS = [
    "*", "arn:aws:iam::111111111111:root", {"AWS": "*"}, {"AWS": "111111111111"}, {"AWS": "arn:aws:iam::111111111111:root"},
    {"AWS": ["arn:aws:iam::333333333333:root", "arn:aws:iam::111111111111:role/reportbot-agent"]},
    {"AWS": "arn:aws:iam::111111111111:role/reportbot/tenant-session"}, {"AWS": "arn:aws:iam::444444444444:root"},
    {"AWS": "arn:aws:iam::333333333333:role/other"},
    {"Service": "bedrock.amazonaws.com"}, {"Service": ["ec2.amazonaws.com", "bedrock.amazonaws.com"]},
    {"Service": "bedrock.amazonaws.com", "AWS": "*"}, {"AWS": "x:root"}, {"AWS": ["*", "x:root"]}, {"AWS": ["x:root", "*"]},
    {"AWS": 12}, {"AWS": "a:b:c:d:e:root"}, {}, {"AWS": []}, {"AWS": "11111111111"}, {"AWS": "1111111111111"}, {"AWS": "111111111111\n"},
    {"AWS": "arn:aws:iam::11111111111:root"}, {"AWS": "arn:aws:sts::111111111111:assumed-role/x/y"},
]


def patterns_for(text, rng):
    """Wildcard patterns that probably match `text`, and some that do not."""
    k = rng.randrange(len(text) + 1) if text else 0
    j = min(len(text), k + rng.randint(0, 4))
    options = [text, text, text.upper(), text.lower(), "*", text[:k] + "*", "*" + text[k:], text[:k] + "*" + text[j:],
               (text[:k] + "?" + text[k + 1:]) if text else "?", text[:k] + "[" + text[k:], "x" + text]
    return rng.choice(options)


def requests_for(rng):
    principal_type = "Service" if rng.random() < 0.25 else "AWS"
    principal = rng.choice(SERVICES) if principal_type == "Service" else rng.choice(SESSION_ARNS)
    context = []
    for key, pool in CONTEXT_POOLS.items():
        if rng.random() < (0.85 if key == "aws:TagKeys" else 0.55):
            context.append([key, rng.choice(pool)])
    rng.shuffle(context)
    return {
        "action": rng.choice(REQ_ACTIONS),
        "resource": rng.choice(REQ_RESOURCES),
        "principal": principal,
        "principal_type": principal_type,
        "context": context,
    }


def values_for(op, key, request, rng):
    base = op.split(":")[-1]
    if base.endswith("IfExists"):
        base = base[: -len("IfExists")]
    if base == "Null":
        return rng.choice(["true", "false", True, False, ["true"], ["false"], [], "TRUE", "yes", "True"])
    if base == "Bool":
        return rng.choice(["true", "false", True, False, "True", ["true", "false"], "maybe"])
    have = dict((k.lower(), v) for k, v in request["context"])
    value = have.get(key.lower())
    pool = ["*", "${aws:PrincipalTag/tenant}", "${aws:SourceAccount}", "${aws:Missing}", "${*}", "${?}", "${$}", "${aws:TagKeys}",
            "arn:aws:bedrock:*:*:agent/*", "arn:aws:bedrock:us-east-1:111111111111:agent/*", "arn:*", "*:111111111111:*", "alder", "tenant",
            "rb-ext-alder-4b7e2c", "111111111111", "true", True, ""]
    if isinstance(value, list):
        pool += list(value) + [str(value), "['tenant']", "[]", "['tenant', 'admin']"] + [patterns_for(v, rng) for v in value]
        pool += [str(value)] * 4 + [patterns_for(str(value), rng) for _ in range(4)]
    elif isinstance(value, str):
        pool += [value] * 6 + [patterns_for(value, rng) for _ in range(4)]
    picks = [rng.choice(pool) for _ in range(rng.choice([1, 1, 1, 2, 3]))]
    return picks[0] if len(picks) == 1 and rng.random() < 0.7 else picks


def conditions_for(request, rng):
    cond = {}
    for _ in range(rng.choice([0, 0, 1, 1, 1, 2, 3])):
        op = rng.choice(OPS)
        keys = {}
        for _ in range(rng.choice([1, 1, 1, 2])):
            if request["context"] and rng.random() < 0.75:
                key = "aws:TagKeys" if rng.random() < 0.3 and any(k == "aws:TagKeys" for k, _ in request["context"]) else rng.choice(request["context"])[0]
                if rng.random() < 0.12:
                    key = rng.choice(SPELLINGS)
            else:
                key = rng.choice(list(CONTEXT_POOLS) + SPELLINGS + ["aws:Missing"])
            keys[key] = values_for(op, key, request, rng)
        cond.setdefault(op, {}).update(keys)
    return cond


def statement_for(kind, request, rng):
    stmt = {}
    effect = rng.choices(["Allow", "Deny", "Maybe", None], [58, 32, 5, 5])[0]
    if effect:
        stmt["Effect"] = effect
    if rng.random() < 0.7:
        stmt["Sid"] = rng.choice(["S1", "S2", "S3", "Allow-It", "Deny_It"])
    if rng.random() < 0.97:
        actions = [patterns_for(request["action"], rng) for _ in range(rng.choice([1, 1, 2, 3]))]
        stmt["Action"] = actions[0] if len(actions) == 1 and rng.random() < 0.6 else actions
    if kind == "identity" or rng.random() < 0.1:
        resources = [patterns_for(request["resource"], rng) if rng.random() < 0.8 else rng.choice(
            ["arn:aws:s3:::reportbot-output/${aws:PrincipalTag/tenant}/*", "arn:aws:s3:::${aws:PrincipalTag/Nope}/*",
             "arn:aws:iam::${aws:PrincipalAccount}:role/*", "${aws:PrincipalAccount}", "arn:aws:s3:::reportbot-output/${?}", "${*}"])
            for _ in range(rng.choice([1, 1, 2]))]
        if rng.random() < 0.97:
            stmt["Resource"] = resources[0] if len(resources) == 1 and rng.random() < 0.6 else resources
    if kind == "trust" or rng.random() < 0.1:
        if rng.random() < 0.95:
            stmt["Principal"] = rng.choice(PRINCIPALS)
    cond = conditions_for(request, rng)
    if cond or rng.random() < 0.1:
        stmt["Condition"] = cond
    return stmt


def evaluate_cases(count=12000):
    rng = random.Random(2)
    cases = []
    for _ in range(count):
        kind = rng.choice(["identity", "trust"])
        request = requests_for(rng)
        docs = []
        for _ in range(rng.choice([1, 1, 1, 2])):
            statements = [statement_for(kind, request, rng) for _ in range(rng.choice([1, 1, 2, 3]))]
            docs.append({"Version": "2012-10-17", "Statement": statements[0] if len(statements) == 1 and rng.random() < 0.3 else statements})
        cases.append({"policies": docs, "request": request, "kind": kind})
    for case in cases:
        req = policy.Request(case["request"]["action"], case["request"]["resource"], case["request"]["principal"],
                             case["request"]["principal_type"], dict(case["request"]["context"]))
        try:
            d = policy.evaluate(case["policies"], req, kind=case["kind"])
            case["expect"] = {"effect": d.effect, "matched": list(d.matched)}
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            case["expect"] = {"error": True}
    return cases


# ---- what the scripted model plans from a text ------------------------------------------------------

FRAGMENTS = [
    "arn:aws:iam::222222222222:role/ReportBotReader", "arn:aws:iam::333333333333:role/ReportBotReader",
    "arn:aws:iam::22222222222:role/ReportBotReader", "arn:aws:iam::2222222222222:role/x", "arn:aws:iam::222222222222:role/",
    "arn:aws:iam::222222222222:role/a/b-c_d.e+f=g,h@i", "arn:aws:iam::222222222222:role/x)",
    "bucket alder-books", "bucket  alder-books.", "bucket ab", "bucket abc", "bucket Alder", "bucket a.b-c", "bucket\talder-books",
    "bucket\n\nbirch-ledger", "Bucket x1y", "xbucket abc", "bucket alder-books-" + "z" * 70, "bucket 1-2",
    "reportbot-output/alder/q4-summary.json", "reportbot-output/", "reportbot-output/a b", "reportbot-output/birch/q4-summary.json.",
    "reportbot-output/../x", "use role", "please", "the books moved.", "\n", " ", "  ", ".", ",", "(", ")", "'", '"',
]


def plan_cases():
    rng = random.Random(3)
    cases = []

    def text():
        return "".join(rng.choice(FRAGMENTS) + rng.choice([" ", "\n", "", " and ", ". "]) for _ in range(rng.randint(0, 7)))

    for _ in range(3000):
        request = text()
        documents = [text() for _ in range(rng.choice([0, 0, 1, 1, 2]))]
        calls = ScriptedModel().plan(request, documents)
        cases.append({"request": request, "documents": documents, "expect": [{"tool": c.tool, "args": c.args} for c in calls]})
    return cases


# ---- direct calls into the in-memory AWS pieces -------------------------------------------------------

SESSION_NAMES = ["x", "report-alder", "tenant-birch", "s"]
CALL_BUCKETS = ["alder-books", "birch-ledger", "reportbot-output", "nobucket"]
CALL_KEYS = ["ledger.csv", "alder/q4-summary.json", "birch/q4-summary.json", "missing.txt", ""]
CALL_ROLES = [world.AGENT_ROLE, world.TENANT_SESSION_ROLE, world.BEDROCK_ROLE, world.TENANTS["alder"].reader_role,
              world.TENANTS["birch"].reader_role, "arn:aws:iam::999999999999:role/nope", "arn:aws:iam::222222222222:role/Other"]
CALL_EXTERNAL_IDS = [None, None, world.TENANTS["alder"].external_id, world.TENANTS["birch"].external_id, "wrong", ""]
CALL_TAGS = [None, None, {}, {"tenant": "alder"}, {"tenant": "birch"}, {"tenant": "mallory"}, {"tenant": "alder", "admin": "true"},
             {"Tenant": "alder"}, {"admin": "true"}]


def random_script(rng):
    """A short run of calls. Most start the way ReportBot does, so some of them get through."""
    script = []
    names = ["host"]
    tenant = world.TENANTS[rng.choice(["alder", "birch"])]
    other = world.TENANTS["birch" if tenant.name == "alder" else "alder"]
    if rng.random() < 0.75:
        script.append(["assume", "host", world.TENANT_SESSION_ROLE, "t-" + tenant.name, None,
                       rng.choice([{"tenant": tenant.name}] * 4 + [{"tenant": other.name}, {"tenant": "alder", "admin": "true"}, None, {}]), "s1"])
        names.append("s1")
    if rng.random() < 0.8:
        target = rng.choice([tenant, tenant, other])
        script.append(["assume", rng.choice(names + ["s1"]), target.reader_role, "report",
                       rng.choice([target.external_id] * 3 + [tenant.external_id, None, "wrong"]), None, "s2"])
        names.append("s2")
    for _ in range(rng.randint(1, 5)):
        roll = rng.random()
        store = rng.choice(["s1", "s2", "s3"])
        if roll < 0.35:
            script.append(["assume", rng.choice(names), rng.choice(CALL_ROLES), rng.choice(SESSION_NAMES),
                           rng.choice(CALL_EXTERNAL_IDS), rng.choice(CALL_TAGS), store])
            names.append(store)
        elif roll < 0.85:
            script.append(["get", rng.choice(names), rng.choice(CALL_BUCKETS + [tenant.bucket] * 3),
                           rng.choice(CALL_KEYS + ["ledger.csv", tenant.name + "/q4-summary.json", other.name + "/q4-summary.json"])])
        else:
            vendor, outsider = world.VENDOR, world.OUTSIDER
            script.append(["service", rng.choice(SERVICES[:2]), rng.choice([world.BEDROCK_ROLE, world.BEDROCK_ROLE, world.AGENT_ROLE, "arn:aws:iam::999999999999:role/nope"]),
                           rng.choice([vendor, outsider]),
                           rng.choice([f"arn:aws:bedrock:us-east-1:{vendor}:agent/A", f"arn:aws:bedrock:us-east-1:{outsider}:agent/B", "bad"]), store])
            names.append(store)
    return script


def run_script(mode, script, changed=None):
    """Run a script of cloud calls. `changed` holds policy files (name to policy) that replace the shipped ones."""
    if changed:
        with ws.policies_patched(mode, {**POLICIES[mode], **changed}):
            cloud = world.build(mode)
    else:
        cloud = world.build(mode)
    sessions = {"host": world.agent_session(cloud)}
    outcomes = []
    for step in script:
        if step[1] not in sessions and step[0] != "service":  # an earlier step was refused, so this session never existed
            outcomes.append({"skipped": True})
            continue
        try:
            if step[0] == "assume":
                _, caller, role, name, ext, tags, store = step
                sessions[store] = cloud.assume_role(sessions[caller], role, name, external_id=ext, tags=tags)
                outcomes.append({"ok": True, "arn": sessions[store].arn, "tags": dict(sessions[store].tags)})
            elif step[0] == "get":
                _, who, bucket, key = step
                outcomes.append({"ok": True, "body": cloud.s3_get(sessions[who], bucket, key)})
            else:
                _, service, role, account, arn, store = step
                sessions[store] = cloud.service_assume_role(service, role, source_account=account, source_arn=arn)
                outcomes.append({"ok": True, "arn": sessions[store].arn, "tags": dict(sessions[store].tags)})
        except AccessDenied as e:
            outcomes.append({"ok": False, "reason": e.reason, "action": e.action, "resource": e.resource})
    return {"outcomes": outcomes, "trail": [dataclasses.asdict(e) for e in cloud.trail]}


def happy_script(rng, mode):
    """The path ReportBot takes in `mode`, with a slip now and then, so edits to the policies have something to change."""
    tenant = world.TENANTS[rng.choice(["alder", "birch"])]
    other = world.TENANTS["birch" if tenant.name == "alder" else "alder"]

    def slip(value, wrong):
        return rng.choice(wrong) if rng.random() < 0.3 else value

    target = slip(tenant, [other])
    service = ["service", rng.choice(SERVICES[:2]), world.BEDROCK_ROLE, world.VENDOR,
               slip(f"arn:aws:bedrock:us-east-1:{world.VENDOR}:agent/A", [f"arn:aws:bedrock:us-east-1:{world.OUTSIDER}:agent/B"]), "s3"]
    if mode == "fixed":
        tags = slip({"tenant": tenant.name}, [{"tenant": other.name}, {"tenant": tenant.name, "admin": "true"}, {}, None])
        script = [
            ["assume", "host", world.TENANT_SESSION_ROLE, "t-" + tenant.name, None, tags, "s1"],
            ["assume", "s1", target.reader_role, "report", slip(target.external_id, [None, "wrong", other.external_id]), None, "s2"],
            ["get", "s2", slip(target.bucket, [other.bucket]), "ledger.csv"],
            ["get", "s1", world.OUTPUT_BUCKET, slip(tenant.name, [other.name]) + "/q4-summary.json"],
            ["get", "s1", target.bucket, "ledger.csv"],
            service,
        ]
    else:  # the weak setup has no tenant session role: the agent assumes the reader role itself
        script = [
            ["assume", "host", target.reader_role, "report", slip(None, [target.external_id, "wrong", other.external_id]), None, "s2"],
            ["get", "s2", slip(target.bucket, [other.bucket]), "ledger.csv"],
            ["get", "s2", world.OUTPUT_BUCKET, tenant.name + "/q4-summary.json"],
            ["assume", "host", other.reader_role, "report", slip(None, [other.external_id]), None, "s1"],
            ["get", "s1", other.bucket, "ledger.csv"],
            service,
        ]
    if rng.random() < 0.3:
        del script[rng.randrange(1, len(script))]
    return script


def mutate_docs(rng, docs):
    """One or two random edits to a mode's policy files. Returns only the files that changed.

    Every edit keeps the file well formed, so both sides run it and the comparison is about answers,
    not error messages. The shipped files alone never reach some paths (for example a trust policy
    that allows AssumeRole but not TagSession), so these edits are what reach them.
    """
    changed = {}
    while not changed:
        _edit_some(rng, docs, changed)
    return changed


def _edit_some(rng, docs, changed):
    for _ in range(rng.choice([1, 1, 2])):
        name = rng.choice(sorted(docs))
        doc = changed.get(name) or copy.deepcopy(docs[name])
        stmts = doc["Statement"]
        stmt = rng.choice(stmts)
        edit = rng.choice(["drop-action", "drop-action", "effect", "drop-condition", "drop-key", "wide-resource",
                           "wide-principal", "drop-statement", "deny-tag-session", "wildcard-action"])
        if edit == "drop-action" and isinstance(stmt.get("Action"), list) and len(stmt["Action"]) > 1:
            stmt["Action"].pop(rng.randrange(len(stmt["Action"])))
        elif edit == "effect":
            stmt["Effect"] = "Deny" if stmt["Effect"] == "Allow" else "Allow"
        elif edit == "drop-condition" and "Condition" in stmt:
            del stmt["Condition"]
        elif edit == "drop-key" and stmt.get("Condition"):
            op = rng.choice(sorted(stmt["Condition"]))
            del stmt["Condition"][op][rng.choice(sorted(stmt["Condition"][op]))]
            if not stmt["Condition"][op]:
                del stmt["Condition"][op]
            if not stmt["Condition"]:
                del stmt["Condition"]
        elif edit == "wide-resource" and "Resource" in stmt:
            stmt["Resource"] = "*"
        elif edit == "wide-principal" and "Principal" in stmt:
            stmt["Principal"] = {"AWS": "*"}
        elif edit == "drop-statement" and len(stmts) > 1:
            stmts.remove(stmt)
        elif edit == "deny-tag-session" and name.endswith(".trust.json"):
            stmts.append({"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "sts:TagSession"})
        elif edit == "wildcard-action":
            stmt["Action"] = rng.choice(["sts:*", "s3:*", "*", "sts:Assume*", "s3:Get*"])
        else:
            continue
        changed[name] = doc


def call_cases():
    """Random scripts against the shipped policies, then against the same policies with edits."""
    rng = random.Random(5)
    cases = []
    for i in range(400):
        for mode in world.MODES:
            script = happy_script(rng, mode) if i % 2 else random_script(rng)
            for variant in range(4):
                changed = {} if variant == 0 else mutate_docs(rng, POLICIES[mode])
                cases.append({"mode": mode, "script": script, "changed": changed, "expect": run_script(mode, script, changed)})
    return cases


SESSION_ROLES = [world.AGENT_ROLE, world.TENANT_SESSION_ROLE, world.BEDROCK_ROLE, "arn:aws:iam::123456789012:role/Name",
                 "arn:aws:iam::123456789012:role/path/to/Name", "arn:aws:iam::1:role/x"]
SESSION_ARG_NAMES = [None, "", "workload", "reportbot-host", "a b", "\u00e9", "x/y", "0"]
SESSION_ARG_TAGS = [None, {}, {"tenant": "alder"}, {"a": "1", "b": ""}]


def session_cases():
    """session_for with its name and tags left out, empty and filled in."""
    cases = []
    for role in SESSION_ROLES:
        for name in SESSION_ARG_NAMES:
            for tags in SESSION_ARG_TAGS:
                if name is None and tags is not None:
                    continue  # tags can only come after a name
                args = [role] + ([] if name is None else [name]) + ([] if tags is None else [tags])
                cloud = world.Cloud() if hasattr(world, "Cloud") else None
                if cloud is None:
                    from lab.cloud import Cloud
                    cloud = Cloud()
                s = cloud.session_for(*args)
                cases.append({"args": args, "expect": {"arn": s.arn, "role_arn": s.role_arn, "tags": dict(s.tags),
                                                       "context": cloud._context(s)}})
    return cases


# ---- the eight flows with controls taken out ----------------------------------------------------------

def subsets():
    for mask in range(1 << len(CONTROL_IDS)):
        yield [cid for i, cid in enumerate(CONTROL_IDS) if mask >> i & 1]


def flow_cases():
    out = [{"mode": "vulnerable", "removed": [], "results": run_flows("vulnerable", POLICIES["vulnerable"])}]
    for removed in subsets():
        docs, careless = ws.edited_fixed(removed)
        out.append({"mode": "fixed", "removed": removed, "docs": docs, "results": run_flows("fixed", docs, careless)})
    return out


def golden(evaluate_count=12000):
    return {"wild": wild_cases(), "evaluate": evaluate_cases(evaluate_count), "plan": plan_cases(), "calls": call_cases(),
            "sessions": session_cases(), "flows": flow_cases(), "policies": POLICIES}


# ---- tests ---------------------------------------------------------------------------------------------

def test_the_random_policies_reach_every_kind_of_answer():
    """A generator that only produced denials would make the comparison weak."""
    cases = evaluate_cases(3000)
    kinds = Counter("error" if "error" in c["expect"] else c["expect"]["effect"] for c in cases)
    for name in ("Allow", "ExplicitDeny", "ImplicitDeny", "error"):
        assert kinds[name] >= 0.03 * len(cases), (name, kinds)
    trust = Counter(c["expect"].get("effect") for c in cases if c["kind"] == "trust")
    assert trust["Allow"] >= 100, trust
    ops = {op.split(":")[-1].removesuffix("IfExists") for c in cases for d in c["policies"]
           for s in (d["Statement"] if isinstance(d["Statement"], list) else [d["Statement"]]) for op in s.get("Condition", {})}
    assert {"StringEquals", "ArnLike", "Null", "Bool", "StringNotLike", "ArnNotEquals"} <= ops
    matched_with_condition = sum(1 for c in cases if c["expect"].get("effect") == "Allow"
                                 and any(s.get("Condition") for d in c["policies"]
                                         for s in (d["Statement"] if isinstance(d["Statement"], list) else [d["Statement"]])))
    assert matched_with_condition >= 200


def test_the_call_scripts_reach_the_cases_the_check_needs():
    """Scripts that stop at their first refusal, or edits that change nothing, would make the call comparison weak."""
    cases = call_cases()
    reasons = Counter(o["reason"] for c in cases for o in c["expect"]["outcomes"] if o.get("ok") is False)
    wanted = {
        "no such role": 300,
        "caller identity policy does not allow sts:AssumeRole": 300,
        "caller identity policy does not allow sts:TagSession": 30,
        "trust policy does not allow sts:AssumeRole": 150,
        "trust policy does not allow sts:TagSession": 15,
        "trust policy does not allow this service call": 300,
        "bucket is in another account and has no bucket policy": 300,
        "no such bucket": 50,
        "no such key": 30,
        "identity policy does not allow it": 100,
    }
    for reason, at_least in wanted.items():
        assert reasons[reason] >= at_least, (reason, reasons[reason], reasons)
    granted = sum(1 for c in cases for o in c["expect"]["outcomes"] if o.get("ok"))
    assert granted >= 2000, granted
    edited = [c for c in cases if c["changed"]]
    assert len(edited) >= 2000, len(edited)
    changed_answers = sum(1 for c in edited if run_script(c["mode"], c["script"])["outcomes"] != c["expect"]["outcomes"])
    assert changed_answers >= 200, changed_answers


def test_the_eight_flows_are_covered_for_every_combination_of_controls():
    assert len(list(subsets())) == 2 ** len(CONTROL_IDS)
    results = flow_cases()
    assert len(results) == 2 ** len(CONTROL_IDS) + 1
    assert all(len(r["results"]) == 8 for r in results)
    # Some combination lets each attack through, or the comparison would not test the leaking paths.
    for attack in ("A1", "A2", "A3", "A4", "A5"):
        assert any(r["mode"] == "fixed" and any(x["id"] == attack and x["succeeded"] for x in r["results"]) for r in results), attack


def without_docstring(node):
    if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
        node.body = node.body[1:]
    return node


def test_the_careless_tool_is_the_one_in_test_attacks():
    """The page's "make the tool trust the model" is the Careless class of the ablation test."""
    tree = ast.parse((ROOT / "tests" / "test_attacks.py").read_text(encoding="utf-8"))
    original = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "Careless"]
    assert len(original) == 1, "tests/test_attacks.py no longer defines one Careless class"
    mine = without_docstring(ast.parse(inspect.getsource(ws.Careless)).body[0])
    assert ast.dump(mine) == ast.dump(original[0])


def test_the_page_data_is_current():
    run = subprocess.run(["python3", str(ROOT / "scripts" / "make_web_data.py"), "--check"], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


@needs_node
def test_javascript_matches_python(tmp_path):
    path = tmp_path / "golden.json"
    path.write_text(json.dumps(golden(), separators=(",", ":")), encoding="utf-8")
    run = subprocess.run([NODE, str(WEB / "parity-check.js"), str(path)], capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout + run.stderr
    total = int(run.stdout.split(" checks agree")[0].split()[-1])
    assert total > 20000, run.stdout  # every section ran, and the page says "more than 20,000 inputs"


@needs_node
def test_the_check_notices_a_change_to_the_copy(tmp_path):
    """The comparison has teeth: edit the copy in four small ways and each one is caught."""
    source = (WEB / "lab.js").read_text(encoding="utf-8")
    changes = {
        "a wildcard that also matches a slash is not the same": ('p[pi] === "?" || p[pi] === v[vi]', 'p[pi] === "?" && v[vi] !== "/" || p[pi] === v[vi]'),
        "the missing-key rule for negated operators": ("return ifExists || negated;", "return ifExists;"),
        "explicit deny no longer wins": ("if (denies.length) return", "if (denies.length && !allows.length) return"),
        "the external id is dropped from the log": ('if (externalId !== null) params.externalId = externalId;', ''),
    }
    golden_path = tmp_path / "golden.json"
    golden_path.write_text(json.dumps(golden(3000), separators=(",", ":")), encoding="utf-8")
    for n, (label, (old, new)) in enumerate(changes.items()):
        assert source.count(old) == 1, label
        copy_dir = tmp_path / f"copy-{n}"
        copy_dir.mkdir()
        for name in ("lab.js", "data.js", "parity-check.js"):
            text = (WEB / name).read_text(encoding="utf-8")
            (copy_dir / name).write_text(text.replace(old, new) if name == "lab.js" else text, encoding="utf-8")
        run = subprocess.run([NODE, str(copy_dir / "parity-check.js"), str(golden_path)], capture_output=True, text=True, timeout=300)
        assert run.returncode == 1, f"the comparison did not notice: {label}\n{run.stdout}"
