(function () {
  "use strict";
  const L = globalThis.ConfusedDeputyLab;
  const X = globalThis.CdlExplain;
  const data = globalThis.CDL_DATA;
  const $ = (id) => document.getElementById(id);

  function el(tag, props, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const child of children || []) node.append(child);
    return node;
  }
  function replace(node, children) { node.replaceChildren(...children); }

  const CONTROL_IDS = data.controls.map((c) => c.id);
  const FILES = [...new Set(data.controls.flatMap((c) => c.files))];
  const FLOW = new Map(data.flows.map((f) => [f.id, f]));
  const labelOf = (id) => data.controls.find((c) => c.id === id).label;
  const inOrder = (ids) => CONTROL_IDS.filter((id) => ids.includes(id));
  const sameSet = (a, b) => a.length === b.length && a.every((x) => b.includes(x));

  const weak = L.runAll("vulnerable", { docs: data.policies.vulnerable, careless: false });
  const weakById = new Map(weak.map((r) => [r.id, r]));
  const baseline = new Map(X.run(L, data, []).results.map((r) => [r.id, r]));

  // The whole state of the page: which controls are out, and which row's log is open.
  let removed = [];
  let open = "A1";

  // ---- words for results ---------------------------------------------------------------------
  function word(r) {
    if (r.kind === "attack") return r.succeeded ? "LEAKED" : "blocked";
    return r.succeeded ? "works" : "broken";
  }
  const goodNews = (r) => (r.kind === "attack" ? !r.succeeded : r.succeeded);

  function cellParts(r, was) {
    const parts = [el("span", { class: "badge " + (goodNews(r) ? "pass" : "fail") }, [word(r)])];
    if (was && was.succeeded !== r.succeeded) parts.push(el("span", { class: "flip" }, ["was " + word(was)]));
    parts.push(el("span", { class: "how" }, [r.detail]));
    return parts;
  }

  // ---- step 1: the table ------------------------------------------------------------------------
  const rowParts = new Map();
  function buildTable() {
    const rows = weak.map((r) => {
      const button = el("button", { type: "button", class: "rowbtn", "aria-pressed": "false" }, [r.id]);
      button.addEventListener("click", () => {
        open = r.id;
        render();
      });
      const fixedCell = el("td", {}, []);
      const row = el("tr", {}, [
        el("th", { scope: "row" }, [button, el("span", { class: "title" }, [r.title])]),
        el("td", {}, cellParts(r, null)),
        fixedCell,
      ]);
      rowParts.set(r.id, { row, button, fixedCell });
      return row;
    });
    replace($("results-body"), rows);
  }

  // ---- step 2: presets and controls -------------------------------------------------------------
  const presetButtons = new Map();
  const boxes = new Map();
  function buildControls() {
    replace($("presets"), data.presets.map((p) => {
      const button = el("button", { type: "button", "aria-pressed": "false" }, [p.label]);
      button.addEventListener("click", () => {
        removed = inOrder(p.remove);
        render();
      });
      presetButtons.set(p.id, button);
      return button;
    }));
    replace($("controls"), data.controls.map((c) => {
      const box = el("input", { type: "checkbox", id: "control-" + c.id }, []);
      box.checked = true;
      box.addEventListener("change", () => {
        removed = inOrder(box.checked ? removed.filter((id) => id !== c.id) : removed.concat(c.id));
        render();
      });
      boxes.set(c.id, box);
      return el("li", { class: "control" }, [
        box,
        el("label", { for: "control-" + c.id }, [c.label]),
        el("p", { class: "small" }, [c.what]),
      ]);
    }));
    $("reset").addEventListener("click", () => {
      removed = [];
      render();
    });
  }

  function para(parts, cls) { return el("p", cls ? { class: cls } : {}, parts); }
  const quoted = (id) => "\u201c" + labelOf(id) + "\u201d";

  function summary(now) {
    if (removed.length === 0) {
      return [para(["Every control is in place. All five attacks are blocked and all three normal uses work."])];
    }
    const out = [para([el("strong", {}, ["Out: "]), removed.map(quoted).join(", ") + "."])];
    if (now.leaks.length === 0) {
      out.push(para(["No attack comes back. Another control still stops each one."]));
    } else {
      out.push(para([el("strong", {}, [now.leaks.join(", ")]), (now.leaks.length === 1 ? " gets" : " get") + " through in the fixed setup now."]));
      const back = X.fixers(L, data, removed);
      for (const id of now.leaks) {
        const ids = back[id];
        out.push(para([id + ": " + (ids.length > 0
          ? "put back " + ids.map(quoted).join(" or ") + " and it is blocked again."
          : "no single control brings it back. It takes more than one.")], "small"));
      }
    }
    out.push(para([now.broken.length > 0
      ? "Normal uses that break: " + now.broken.join(", ") + "."
      : "All three normal uses still work."]));
    const preset = data.presets.find((p) => sameSet(p.remove, removed));
    if (preset) out.push(para([el("strong", {}, ["What this shows: "]), preset.note], "small"));
    return out;
  }

  // ---- step 3: the log of one row ---------------------------------------------------------------
  function requestText(request) {
    return Object.entries(request)
      .filter(([k]) => k !== "roleArn")
      .map(([k, v]) => k + ": " + (typeof v === "string" ? v : JSON.stringify(v)))
      .join("; ");
  }
  function eventList(trail) {
    if (trail.length === 0) return [para(["No calls were made."], "small")];
    return [el("ol", { class: "events" }, trail.map((e) => {
      const denied = e.error !== null;
      return el("li", { class: "event" }, [
        el("span", { class: "badge " + (denied ? "denied" : "plain") }, [denied ? "denied" : "ok"]),
        el("strong", {}, [e.eventName]),
        " by ",
        el("code", {}, [e.caller]),
        " on ",
        el("code", {}, [e.target]),
        el("span", { class: "how" }, [requestText(e.request)]),
      ]);
    }))];
  }
  function detail(now) {
    const r = now.get(open);
    const w = weakById.get(open);
    const info = FLOW.get(open);
    const kids = [el("h3", {}, [open + ": " + r.title]), para([info.what])];
    if (info.weak) kids.push(para(["Why the weak setup lets it through: " + info.weak], "small"));
    kids.push(el("div", { class: "two" }, [
      el("section", {}, [el("h4", {}, ["Weak setup: " + word(w)])].concat(eventList(w.trail))),
      el("section", {}, [el("h4", {}, ["Fixed setup: " + word(r)])].concat(eventList(r.trail))),
    ]));
    replace($("detail"), kids);
  }

  // ---- step 4: the policy files, with the lines you took out marked ----------------------------------
  const fileParts = new Map();
  function buildFiles() {
    replace($("files"), FILES.map((name) => {
      const summaryNode = el("summary", {}, [name]);
      const pre = el("pre", { class: "diff" }, []);
      fileParts.set(name, { summaryNode, pre });
      return el("details", {}, [summaryNode, pre]);
    }));
  }
  const PREFIX = { same: "  ", gone: "- ", added: "+ " };
  function files(docs) {
    for (const name of FILES) {
      const { summaryNode, pre } = fileParts.get(name);
      const lines = X.lineDiff(
        JSON.stringify(data.policies.fixed[name], null, 2).split("\n"),
        JSON.stringify(docs[name], null, 2).split("\n"),
      );
      const changed = lines.some((l) => l.kind !== "same");
      replace(summaryNode, [name + (changed ? " (changed by your choices)" : "")]);
      replace(pre, lines.map((l) => el("span", { class: "line " + l.kind }, [PREFIX[l.kind] + l.text + "\n"])));
    }
    $("careful-note").hidden = !removed.includes("careful-tool");
  }

  // ---- put the state on the page --------------------------------------------------------------
  function render() {
    const now = X.run(L, data, removed);
    const byId = new Map(now.results.map((r) => [r.id, r]));
    replace($("fixed-head"), ["Fixed setup, " + (CONTROL_IDS.length - removed.length) + " of " + CONTROL_IDS.length + " controls in place"]);
    for (const [id, parts] of rowParts) {
      const r = byId.get(id);
      replace(parts.fixedCell, cellParts(r, baseline.get(id)));
      parts.row.className = r.succeeded !== baseline.get(id).succeeded ? "changed" : "";
      parts.button.setAttribute("aria-pressed", String(id === open));
    }
    for (const [id, box] of boxes) box.checked = !removed.includes(id);
    for (const p of data.presets) presetButtons.get(p.id).setAttribute("aria-pressed", String(sameSet(p.remove, removed)));
    replace($("summary"), summary(now));
    detail(byId);
    files(L.applyControls(data.policies.fixed, data.controls, removed).docs);
  }

  buildTable();
  buildControls();
  buildFiles();
  render();
})();
