// Usage: node web/parity-check.js golden.json
// golden.json is written by tests/test_web_parity.py from the real Python code.
// Prints one line per mismatch and exits 1 if there is any. Not used by the page.
"use strict";
const fs = require("fs");
const path = require("path");
const data = require(path.join(__dirname, "data.js"));
const L = require(path.join(__dirname, "lab.js"));

const golden = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const bad = [];
const counts = {};

// The same text for the same value, whatever order the keys were made in.
function canon(v) {
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (v !== null && typeof v === "object") {
    return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}
const clip = (v) => canon(v).slice(0, 160);
// Shows the first place two values differ, with some text around it.
function where(got, want) {
  const a = canon(got);
  const b = canon(want);
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  const from = Math.max(0, i - 50);
  return `first difference at ${i}: js ...${a.slice(from, i + 70)} py ...${b.slice(from, i + 70)}`;
}
function check(section, label, got, want) {
  counts[section] = (counts[section] || 0) + 1;
  if (canon(got) !== canon(want)) bad.push(`${section} ${label}: ${where(got, want)}`);
}

// ---- wildcards ------------------------------------------------------------------------
for (const c of golden.wild) check("wild", clip([c.pattern, c.value, c.case]), L.wild(c.pattern, c.value, c.case), c.expect);

// ---- the policy evaluator ----------------------------------------------------------------
function evaluateCase(c) {
  const req = {
    action: c.request.action,
    resource: c.request.resource,
    principal: c.request.principal,
    principalType: c.request.principal_type,
    context: new Map(c.request.context),
  };
  try {
    const d = L.evaluate(c.policies, req, c.kind);
    return { effect: d.effect, matched: d.matched };
  } catch (e) {
    return { error: true };
  }
}
for (const c of golden.evaluate) check("evaluate", clip([c.policies, c.request, c.kind]), evaluateCase(c), c.expect);

// ---- what the scripted model plans from a text -----------------------------------------
for (const c of golden.plan) {
  const calls = new L.ScriptedModel().plan(c.request, c.documents);
  check("plan", clip([c.request, c.documents]), calls, c.expect);
}

// ---- direct calls into the in-memory AWS pieces ------------------------------------------------
const shapeTrail = (trail) => trail.map((e) => ({ event_id: e.eventId, event_name: e.eventName, caller: e.caller, target: e.target, error: e.error, request: e.request }));
function runScript(c) {
  const cloud = L.build(c.mode, Object.assign({}, data.policies[c.mode], c.changed));
  const sessions = { host: L.agentSession(cloud) };
  const outcomes = [];
  for (const step of c.script) {
    if (step[0] !== "service" && !Object.hasOwn(sessions, step[1])) {
      outcomes.push({ skipped: true }); // an earlier step was refused, so this session never existed
      continue;
    }
    try {
      if (step[0] === "assume") {
        const [, caller, role, name, externalId, tags, store] = step;
        sessions[store] = cloud.assumeRole(sessions[caller], role, name, { externalId, tags: tags || undefined });
        outcomes.push({ ok: true, arn: sessions[store].arn, tags: sessions[store].tags });
      } else if (step[0] === "get") {
        const [, who, bucket, key] = step;
        outcomes.push({ ok: true, body: cloud.s3Get(sessions[who], bucket, key) });
      } else {
        const [, service, role, account, arn, store] = step;
        sessions[store] = cloud.serviceAssumeRole(service, role, account, arn);
        outcomes.push({ ok: true, arn: sessions[store].arn, tags: sessions[store].tags });
      }
    } catch (e) {
      if (!(e instanceof L.AccessDenied)) throw e;
      outcomes.push({ ok: false, reason: e.reason, action: e.action, resource: e.resource });
    }
  }
  return { outcomes, trail: shapeTrail(cloud.trail) };
}
for (const c of golden.calls) check("calls", c.mode + " " + clip([c.script, Object.keys(c.changed)]), runScript(c), c.expect);

// ---- starting sessions, with the name and tags left out, empty and filled in ----------------
for (const c of golden.sessions) {
  const cloud = new L.Cloud();
  const args = c.args.map((a) => (a !== null && typeof a === "object" ? Object.assign({}, a) : a));
  const s = cloud.sessionFor(...args);
  if (args.length > 2) args[2].changedAfterwards = "yes"; // the session keeps its own copy of the tags
  const got = { arn: s.arn, role_arn: s.roleArn, tags: s.tags, context: Object.fromEntries(cloud._context(s)) };
  check("sessions", clip(c.args), got, c.expect);
}

// ---- the eight flows, with controls taken out -------------------------------------------------
const shapeResult = (r) => ({
  id: r.id,
  title: r.title,
  kind: r.kind,
  succeeded: r.succeeded,
  detail: r.detail,
  trail: shapeTrail(r.trail),
});
for (const c of golden.flows) {
  const label = c.mode + " removed=" + JSON.stringify(c.removed);
  let env;
  if (c.mode === "fixed") {
    env = L.applyControls(data.policies.fixed, data.controls, c.removed);
    check("docs", label, env.docs, c.docs);
  } else {
    env = { docs: data.policies.vulnerable, careless: false };
  }
  check("flows", label, L.runAll(c.mode, env).map(shapeResult), c.results);
}

// ---- the page's data matches the policy files the Python reads ------------------------------
for (const mode of L.MODES) check("policies", mode, data.policies[mode], golden.policies[mode]);

const total = Object.values(counts).reduce((a, b) => a + b, 0);
if (bad.length) {
  console.log(bad.slice(0, 40).join("\n"));
  console.log(`${bad.length} of ${total} checks differ`);
  process.exit(1);
}
console.log(`${total} checks agree: ` + Object.entries(counts).map(([k, v]) => `${k} ${v}`).join(", "));
