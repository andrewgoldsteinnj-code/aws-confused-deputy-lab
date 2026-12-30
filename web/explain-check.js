// Usage: node web/explain-check.js
// Prints, for every combination of removed controls, what the page's own helper code (explain.js) says:
// which attacks get through, which normal uses break, which control put back stops each attack, and whether
// the line diffs of the policy files add up. tests/test_web_page.py compares this with the Python lab.
// Not used by the page.
"use strict";
const path = require("path");
const data = require(path.join(__dirname, "data.js"));
const L = require(path.join(__dirname, "lab.js"));
const X = require(path.join(__dirname, "explain.js"));

const ids = data.controls.map((c) => c.id);
const out = [];
for (let mask = 0; mask < 1 << ids.length; mask++) {
  const removed = ids.filter((_, i) => (mask >> i) & 1);
  const now = X.run(L, data, removed);
  const docs = L.applyControls(data.policies.fixed, data.controls, removed).docs;
  const files = {};
  for (const name of Object.keys(data.policies.fixed)) {
    const before = JSON.stringify(data.policies.fixed[name], null, 2).split("\n");
    const after = JSON.stringify(docs[name], null, 2).split("\n");
    const lines = X.lineDiff(before, after);
    const rebuiltBefore = lines.filter((l) => l.kind !== "added").map((l) => l.text);
    const rebuiltAfter = lines.filter((l) => l.kind !== "gone").map((l) => l.text);
    files[name] = {
      adds_up: JSON.stringify(rebuiltBefore) === JSON.stringify(before) && JSON.stringify(rebuiltAfter) === JSON.stringify(after),
      changed: lines.some((l) => l.kind !== "same"),
    };
  }
  out.push({ removed, leaks: now.leaks, broken: now.broken, fixers: X.fixers(L, data, removed), files });
}
process.stdout.write(JSON.stringify(out));
