(function () {
  "use strict";
  // Page logic that is not a copy of the lab: which attacks get through with some controls out,
  // which control put back alone stops an attack again, and how two policy texts differ.
  // tests/test_web_page.py runs these on every combination and compares with the Python lab.

  // The fixed setup with the controls in `removed` taken out: every flow, and which ones matter.
  function run(L, data, removed) {
    const results = L.runAll("fixed", L.applyControls(data.policies.fixed, data.controls, removed));
    return {
      results,
      leaks: results.filter((r) => r.kind === "attack" && r.succeeded).map((r) => r.id),
      broken: results.filter((r) => r.kind === "normal" && !r.succeeded).map((r) => r.id),
    };
  }

  // For each attack that gets through, the removed controls that stop it again when put back alone.
  function fixers(L, data, removed) {
    const now = run(L, data, removed);
    const out = {};
    for (const id of now.leaks) out[id] = [];
    for (const control of removed) {
      const back = run(L, data, removed.filter((c) => c !== control));
      for (const id of now.leaks) if (!back.leaks.includes(id)) out[id].push(control);
    }
    return out;
  }

  // A line diff of two arrays of lines: [{kind: "same" | "gone" | "added", text}].
  function lineDiff(a, b) {
    const table = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
    for (let i = a.length - 1; i >= 0; i--) {
      for (let j = b.length - 1; j >= 0; j--) {
        table[i][j] = a[i] === b[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
      }
    }
    const out = [];
    let i = 0;
    let j = 0;
    while (i < a.length && j < b.length) {
      if (a[i] === b[j]) {
        out.push({ kind: "same", text: a[i] });
        i++;
        j++;
      } else if (table[i + 1][j] >= table[i][j + 1]) {
        out.push({ kind: "gone", text: a[i++] });
      } else {
        out.push({ kind: "added", text: b[j++] });
      }
    }
    while (i < a.length) out.push({ kind: "gone", text: a[i++] });
    while (j < b.length) out.push({ kind: "added", text: b[j++] });
    return out;
  }

  const api = { run, fixers, lineDiff };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  globalThis.CdlExplain = api;
})();
