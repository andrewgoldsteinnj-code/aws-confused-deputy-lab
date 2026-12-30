"""Check that the comparison behind web/lab.js would notice a mistake in the copy (DECISIONS D11).

    python scripts/mutate_web_copy.py

Makes each deliberate edit in MUTATIONS to a temporary copy of web/lab.js, one at a time, and runs
web/parity-check.js on it against what the Python lab answers. An edit the comparison does not
notice is printed, and the script exits 1 unless it is listed in EQUIVALENT. Takes about a minute.
Needs node. tests/test_web_parity.py checks that every edit still applies to the copy exactly once.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"

# (what the edit does, text in web/lab.js, what replaces it)
MUTATIONS = [
    ('splitMax limit 5->4',
     'splitMax(policyVal, ":", 5)',
     'splitMax(policyVal, ":", 4)'),
    ('lookup not case-insensitive',
     'if (k.toLowerCase() === low) return v;',
     'if (false) return v;'),
    ('ForAllValues false on empty',
     'return reqSet.every(',
     'return reqSet.length > 0 && reqSet.every('),
    ('negated applied in set mode',
     'if (setMode === "all") return reqSet.every((r) => resolved.some((p) => fn(p, r)));',
     'if (setMode === "all") return reqSet.every((r) => resolved.some((p) => negated ? !fn(p, r) : fn(p, r)));'),
    ('pyRepr always single quote',
     'if (text.includes("\'") && !text.includes(\'"\')) quote = \'"\';',
     ''),
    ('pyRepr no hex escapes',
     'else if (cp < 0x20 || cp === 0x7f) out += "\\\\x" + cp.toString(16).padStart(2, "0");',
     ''),
    ('pyRepr no backslash escape',
     'if (ch === quote || ch === "\\\\") out += "\\\\" + ch;',
     'if (ch === quote) out += "\\\\" + ch;'),
    ('pyRepr no tab escape',
     'else if (ch === "\\t") out += "\\\\t";',
     ''),
    ('ArnNotEquals not negated',
     '["ArnNotEquals", [arnLike, true]]',
     '["ArnNotEquals", [arnLike, false]]'),
    ('Null inverted',
     'return (reqVal === undefined) === (pyStr(values[0]).toLowerCase() === "true");',
     'return (reqVal === undefined) !== (pyStr(values[0]).toLowerCase() === "true");'),
    ('Bool missing key true',
     'if (reqVal === undefined) return ifExists;',
     'if (reqVal === undefined) return true;'),
    ('unresolved var matches',
     'if (e instanceof Unresolved) continue; // an unresolved variable matches nothing',
     'if (e instanceof Unresolved) { resolved.push(""); continue; }'),
    ('substitute escape ${*}',
     'if (key === "*" || key === "?" || key === "$") return key;',
     'if (key === "?" || key === "$") return key;'),
    ('action case sensitive',
     'matchAny(asList(stmt.Action), req.action, req.context, false)',
     'matchAny(asList(stmt.Action), req.action, req.context, true)'),
    ('resource case insensitive',
     'matchAny(asList(stmt.Resource), req.resource, req.context, true)',
     'matchAny(asList(stmt.Resource), req.resource, req.context, false)'),
    ('principal aws:PrincipalArn ignored',
     ' || p === req.context.get("aws:PrincipalArn")',
     ''),
    ('12 digit account',
     '/^[0-9]{12}$/',
     '/^[0-9]{11,12}$/'),
    ('root only first account compare',
     'if (accountOf(req.principal) === parts[4]) return true;',
     'if (req.principal.includes(parts[4])) return true;'),
    ('Service list match any',
     'return asList(principal.Service).includes(req.principal);',
     'return asList(principal.Service).some((s) => req.principal.endsWith(s));'),
    ('effect other than Deny is deny',
     '(stmt.Effect === DENY ? denies : allows)',
     '(stmt.Effect !== ALLOW ? denies : allows)'),
    ('condition OR across keys',
     'if (!oneCondition(op, key, asList(values), ctx)) return false;',
     'if (oneCondition(op, key, asList(values), ctx)) return true;'),
    ('tag keys not set',
     'ctx.set("aws:TagKeys", Object.keys(tags));',
     ''),
    ('request tags not set',
     'for (const [k, v] of Object.entries(tags)) ctx.set("aws:RequestTag/" + k, v);',
     ''),
    ('external id not in context',
     'if (externalId !== null) ctx.set("sts:ExternalId", externalId);',
     ''),
    ('principal tags not in context',
     'for (const [k, v] of Object.entries(session.tags)) ctx.set("aws:PrincipalTag/" + k, v);',
     ''),
    ('principal arn not in context',
     '["aws:PrincipalArn", session.roleArn],',
     ''),
    ('caller policy skipped',
     'if (!evaluate(caller.policies, req).allowed) throw deny(',
     'if (false) throw deny('),
    ('trust check skipped for TagSession',
     'if (!evaluate([target.trust], req, "trust").allowed) throw deny(',
     'if (action === "sts:AssumeRole" && !evaluate([target.trust], req, "trust").allowed) throw deny('),
    ('TagSession only when tags',
     'const actions = hasTags ? ["sts:AssumeRole", "sts:TagSession"] : ["sts:AssumeRole"];',
     'const actions = ["sts:AssumeRole"];'),
    ('s3 owner check removed',
     'else if (owner !== sessionAccount(session)) reason = "bucket is in another account and has no bucket policy";',
     ''),
    ('s3 identity check removed',
     'else if (!this._identityCheck(session, action, resource).allowed) reason = "identity policy does not allow it";',
     ''),
    ('no such key reason',
     'throw new AccessDenied(action, resource, "no such key");',
     'throw new AccessDenied(action, resource, "missing");'),
    ('denied s3 not logged',
     'this._log("GetObject", session.arn, resource, "AccessDenied", params);',
     ''),
    ('service reason text',
     '"trust policy does not allow this service call"',
     '"trust policy does not allow this call"'),
    ('service session arn name',
     'sessionArn(roleArn, "service")',
     'sessionArn(roleArn, "svc")'),
    ('a1 detail text',
     "the tool dropped the model's role and bucket",
     'the tool dropped the role and bucket'),
    ('model bucket regex min',
     '{2,62}',
     '{3,62}'),
    ('model arn regex slash',
     'role\\/[A-Za-z0-9_+=,.@/-]+',
     'role\\/[A-Za-z0-9_+=,.@-]+'),
    ('report regex dots',
     'reportbot-output\\/([A-Za-z0-9_./-]+)',
     'reportbot-output\\/([A-Za-z0-9_/-]+)'),
    ('careless uses reg bucket',
     'return this.cloud.s3Get(s, Object.hasOwn(call.args, "bucket") ? call.args.bucket : reg.bucket, call.args.key);',
     'return this.cloud.s3Get(s, reg.bucket, call.args.key);'),
    ('careless session name',
     'this.cloud.assumeRole(ts, call.args.role_arn, "x", { externalId: reg.externalId });',
     'this.cloud.assumeRole(ts, call.args.role_arn, "y", { externalId: reg.externalId });'),
    ('prune stops early',
     'while (k >= 3 &&',
     'while (k >= 4 &&'),
    ('set value not cloned',
     'holder[last] = clone(edit.value);',
     'holder[last] = edit.value;'),
    ('seed body format',
     '\'{"tenant": "\' + t.name + \'", "sample": true}\'',
     '\'{"tenant":"\' + t.name + \'","sample":true}\''),
    ('session name default',
     'sessionFor(roleArn, name = "workload", tags = undefined)',
     'sessionFor(roleArn, name = "work", tags = undefined)'),
    ('session name empty gets default',
     'arn: sessionArn(roleArn, name), roleArn',
     'arn: sessionArn(roleArn, name || "workload"), roleArn'),
    ('session tags shared not copied',
     'tags: Object.assign({}, tags || {}) };\n    }\n\n    _context',
     'tags: tags || {} };\n    }\n\n    _context'),
    ('a5 outsider arn',
     '":agent/OUTSIDERAGENT"',
     '":agent/OUTSIDER"'),
    ('n1 compare',
     'a.detail + " | " + c.detail',
     'a.detail + "|" + c.detail'),
]

# Edits no answer can show, with the reason. They stay in the list so the reason is written down.
EQUIVALENT = {
    "set value not cloned": "the only value a control sets is a string, and a string cannot be changed afterwards",
}


def applies(source: str, old: str) -> bool:
    return source.count(old) == 1


def main() -> int:
    node = shutil.which("node")
    if node is None:
        print("node is not installed", file=sys.stderr)
        return 2
    sys.path.insert(0, str(ROOT))
    from tests.test_web_parity import golden

    source = (WEB / "lab.js").read_text(encoding="utf-8")
    missed = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "golden.json").write_text(json.dumps(golden(), separators=(",", ":")), encoding="utf-8")
        for name in ("data.js", "parity-check.js"):
            shutil.copy(WEB / name, tmp / name)
        for label, old, new in MUTATIONS:
            if not applies(source, old):
                print(f"does not apply exactly once: {label}", file=sys.stderr)
                return 2
            (tmp / "lab.js").write_text(source.replace(old, new), encoding="utf-8")
            done = subprocess.run([node, str(tmp / "parity-check.js"), str(tmp / "golden.json")], capture_output=True, text=True)
            if done.returncode == 0:
                missed.append(label)
                print("not noticed:", label)
    unexpected = [m for m in missed if m not in EQUIVALENT]
    print(f"{len(MUTATIONS)} edits, {len(MUTATIONS) - len(missed)} noticed, {len(missed)} not ({len(unexpected)} unexpected)")
    return 1 if unexpected else 0


if __name__ == "__main__":
    raise SystemExit(main())
