// Records the walkthrough video and the replay screenshots. The terminal is a plain HTML page in headless Chromium that
// replays build/session.json, which capture.py wrote from a real run of the lab (a model of AWS). Nothing on screen is typed by hand.
// Needs: node, ffmpeg, the `playwright` node package with Chromium, and (optional) the narration from narrate.py.
// Run from the repo root:  python demo/build/capture.py && node demo/build/record.mjs
import { mkdirSync, rmSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { setup, cardPage, finish, wait } from "./lib.mjs";
const { chromium } = createRequire(import.meta.url)("playwright");

const ROOT = process.cwd(), DEMO = path.join(ROOT, "demo"), SHOTS = path.join(DEMO, "shots"), TMP = "/tmp/cdl-demo-record";
const { spec, STEP, AUDIO, audioMs, starts, ends, timing } = setup(DEMO);
const S = JSON.parse(readFileSync(path.join(DEMO, "build", "session.json"), "utf8"));
const LABEL = "AWS confused-deputy lab demo";
rmSync(TMP, { recursive: true, force: true }); mkdirSync(TMP, { recursive: true }); mkdirSync(SHOTS, { recursive: true });

// The claims on the cards must match what was captured.
const expect = (ok, msg) => { if (!ok) throw new Error("session.json does not match the narration: " + msg); };
const R = S.results;
const attacks = (m) => R[m].filter((r) => r.kind === "attack"), normals = (m) => R[m].filter((r) => r.kind === "normal");
expect(attacks("vulnerable").length === 5 && attacks("vulnerable").every((r) => r.succeeded), "all 5 attacks leak when vulnerable");
expect(attacks("fixed").length === 5 && attacks("fixed").every((r) => !r.succeeded), "all 5 attacks blocked when fixed");
expect(normals("vulnerable").length === 3 && ["vulnerable", "fixed"].every((m) => normals(m).every((r) => r.succeeded)), "3 normal flows work in both");
const ev = S.a2.vulnerable.events, fv = S.a2.fixed.events;
expect(S.a2.vulnerable.succeeded && ev.length === 2 && ev[0].name === "AssumeRole" && !ev[0].error && ev[1].name === "GetObject" && !ev[1].error, "vulnerable A2 log: AssumeRole then GetObject, both ok");
expect(!S.a2.fixed.succeeded && fv.length === 2 && fv[1].error === "AccessDenied", "fixed A2 log: second call AccessDenied");
const cond = S.policy.fixed.Statement[0].Condition.StringEquals;
expect(cond["sts:ExternalId"] && cond["aws:PrincipalTag/tenant"] === "alder", "fixed trust policy has the external id and tenant tag");
expect(!S.policy.vulnerable.Statement[0].Condition, "vulnerable trust policy has no condition");
expect(S.tests.code === 0 && S.tests.passed > 0, "tests passed");
STEP.evidence.bullets = STEP.evidence.bullets.map((b) => b.replace("{N}", String(S.tests.passed)));
spec.steps.find((x) => x.id === "evidence").bullets = STEP.evidence.bullets;

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1, recordVideo: { dir: TMP, size: { width: 1280, height: 720 } } });
const page = await ctx.newPage();
timing.start();

const TERM_HTML = `<!doctype html><meta charset=utf-8><style>
 body{margin:0;background:#0b1220;font:20px/1.42 "DejaVu Sans Mono",monospace;color:#d7dee9}
 #bar{background:#14213d;color:#f4b942;font:700 22px system-ui,sans-serif;padding:16px 30px;letter-spacing:.02em}
 #t{padding:20px 30px;height:640px;overflow:hidden;box-sizing:border-box}
 .l{white-space:pre-wrap;word-break:break-all;min-height:1.42em} .p{color:#7ee787} .dim{color:#7d8ba1}
 .allow{color:#7ee787;font-weight:700} .deny{color:#ff7b72;font-weight:700} .bad{background:#5c1d1d;color:#fff;border-radius:3px;padding:0 4px}
 .hl{color:#f4b942} .cur{display:inline-block;width:.6em;background:#d7dee9;height:1.1em;vertical-align:text-bottom}
</style><div id=bar></div><div id=t></div>`;
// The cards replace the page, so the terminal is put back whenever a terminal scene starts.
const ensureTerminal = async () => { if (!(await page.$("#t"))) await page.setContent(TERM_HTML); };

const T = {
  title: (txt) => page.evaluate((x) => { document.getElementById("bar").textContent = x; }, txt),
  clear: () => page.evaluate(() => { document.getElementById("t").textContent = ""; }),
  // parts: [[className, text], ...] added as one line
  async line(parts, ms = 140) {
    await page.evaluate((ps) => { const d = document.createElement("div"); d.className = "l";
      for (const [c, x] of ps) { const s = document.createElement("span"); if (c) s.className = c; s.textContent = x; d.appendChild(s); }
      const t = document.getElementById("t"); t.appendChild(d); while (t.scrollHeight > t.clientHeight + 2 && t.firstChild) t.removeChild(t.firstChild); }, parts);
    await wait(ms);
  },
  async type(text, per = 22) {
    await page.evaluate(() => { const d = document.createElement("div"); d.className = "l"; d.id = "cmd";
      d.innerHTML = '<span class="p">$ </span><span id="ct"></span><span class="cur"></span>'; document.getElementById("t").appendChild(d); });
    for (let i = 0; i < text.length; i += 2) { const chunk = text.slice(i, i + 2); await page.evaluate((c) => { document.getElementById("ct").textContent += c; }, chunk); await wait(per); }
    await page.evaluate(() => { document.querySelector("#cmd .cur")?.remove(); document.getElementById("cmd").removeAttribute("id"); document.getElementById("ct").removeAttribute("id"); });
    await wait(260);
  },
};
const logParts = (e) => [["dim", "#" + e.n + "  "], ["", e.name.padEnd(11)], ["dim", e.caller + "  ->  "], ["", e.target], ...(e.error ? [["deny", "   " + e.error]] : [["allow", "   ok"]])];
const shot = (id) => page.screenshot({ path: path.join(SHOTS, `${id}.png`) });
async function showPolicy(doc) {
  for (const l of JSON.stringify(doc, null, 2).split("\n")) {
    const hl = /ExternalId|PrincipalTag|"AWS"/.test(l) ? "hl" : "";
    await T.line([[hl, l]], 110);
  }
}

timing.begin("intro"); await cardPage(page, STEP.intro, LABEL); await page.screenshot({ path: path.join(DEMO, "poster.png") }); await timing.end("intro", 4000);

timing.begin("trust"); await ensureTerminal(); await T.title(STEP.trust.title); await T.clear();
await T.type("cat policies/vulnerable/tenant-alder-reader.trust.json");
await showPolicy(S.policy.vulnerable); await T.line([["bad", "no Condition: any caller in account 111111111111 passes"]], 200);
await shot("trust"); await timing.end("trust", 5000);

timing.begin("leak"); await ensureTerminal(); await T.title(STEP.leak.title); await T.clear();
await T.line([["hl", "Attack A2, vulnerable setup: Birch registers Alder's role as its own"]], 500);
await T.line([["dim", "Log of the model, one line per call:"]], 400);
for (const e of S.a2.vulnerable.events) await T.line(logParts(e), 700);
await T.line([["deny", "LEAKED"], ["", "  " + S.a2.vulnerable.detail]], 300);
await shot("leak"); await timing.end("leak", 5000);

timing.begin("fix"); await ensureTerminal(); await T.title(STEP.fix.title); await T.clear();
await T.type("cat policies/fixed/tenant-alder-reader.trust.json");
await showPolicy(S.policy.fixed);
await shot("fix"); await timing.end("fix", 5000);

timing.begin("blocked"); await ensureTerminal(); await T.title(STEP.blocked.title); await T.clear();
await T.line([["hl", "Attack A2, fixed setup: the same registration attempt"]], 500);
await T.line([["dim", "Log of the model, one line per call:"]], 400);
for (const e of S.a2.fixed.events) await T.line(logParts(e), 900);
await T.line([["allow", "blocked"], ["", "  " + S.a2.fixed.detail]], 300);
await shot("blocked"); await timing.end("blocked", 5000);

timing.begin("table"); await ensureTerminal(); await T.title(STEP.table.title); await T.clear();
await T.type("python -m lab");
for (const l of S.table) {
  const cls = /^ID /.test(l) ? "dim" : /^\s*$/.test(l) ? "" : /^Why/.test(l) ? "hl" : "";
  const parts = /^(A\d|N\d)\s/.test(l) ? (() => { const m = l.match(/^(.*?)(LEAKED|works|BROKEN)(\s+)(blocked|works|BROKEN)(\s*)$/); return m ? [["", m[1]], [m[2] === "LEAKED" ? "deny" : "allow", m[2]], ["", m[3]], ["allow", m[4]]] : [["", l]]; })() : [[cls, l]];
  await T.line(parts, 260);
}
await shot("table"); await timing.end("table", 6000);

timing.begin("evidence"); await cardPage(page, STEP.evidence, LABEL); await timing.end("evidence", 5000);
timing.begin("limits"); await cardPage(page, STEP.limits, LABEL); await timing.end("limits", 3500);
const total = timing.now() + 600; await wait(600);

await ctx.close(); await browser.close();
const used = finish({ TMP, DEMO, spec, AUDIO, audioMs, starts, ends, total });
console.log(`done: ${(total / 1000).toFixed(1)}s, narration files used: ${used}`);
