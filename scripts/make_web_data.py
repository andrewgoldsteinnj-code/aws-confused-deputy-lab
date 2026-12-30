"""Write web/data.js: the policy files and the list of controls the browser page uses.

    python scripts/make_web_data.py            # rewrite web/data.js
    python scripts/make_web_data.py --check    # exit 1 if the file is out of date

The page cannot read files, so it gets the policy files from policies/ and the controls from
web/controls.json inside one script. This script checks that every control still points at a
real line of a real policy file before it writes anything (DECISIONS D11).

`apply_controls` is the Python version of what the page does when you take a control out. The
tests import it, so the page and the Python edit the policy files in one agreed way.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICIES = ROOT / "policies"
CONTROLS = ROOT / "web" / "controls.json"
OUT = ROOT / "web" / "data.js"
MODES = ("vulnerable", "fixed")
ATTACKS = {"A1", "A2", "A3", "A4", "A5"}
FLOW_IDS = ["A1", "A2", "A3", "A4", "A5", "N1", "N2", "N3"]
CODES = {"careful-tool"}

HEADER = (
    "// Written by scripts/make_web_data.py from policies/ and web/controls.json. Do not edit by hand.\n"
    "// tests/test_web_parity.py fails if this file is out of date.\n"
)


def load_policies() -> dict[str, dict[str, dict]]:
    return {
        mode: {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((POLICIES / mode).glob("*.json"))}
        for mode in MODES
    }


def load_controls() -> dict:
    return json.loads(CONTROLS.read_text(encoding="utf-8"))


def _chain(doc, path):
    """The containers along `path`: chain[k] is the value at path[:k]."""
    chain = [doc]
    for key in path[:-1]:
        chain.append(chain[-1][key])
    return chain


def apply_edit(docs: dict[str, dict], edit: dict) -> None:
    """Apply one edit to `docs` (a dict of file name to policy document) in place.

    "set" replaces a value that is there. "delete" removes a key, then removes any object
    the delete left empty, up to but not including the statement itself.
    """
    doc = docs[edit["file"]]
    path = edit["path"]
    chain = _chain(doc, path)
    if edit["op"] == "set":
        if path[-1] not in chain[-1]:
            raise KeyError(path[-1])  # "set" only replaces a value that is already there
        chain[-1][path[-1]] = copy.deepcopy(edit["value"])
        return
    if edit["op"] != "delete":
        raise ValueError(f"unknown edit {edit['op']!r}")
    del chain[-1][path[-1]]
    k = len(path) - 1
    while k >= 3 and chain[k] == {}:
        del chain[k - 1][path[k - 1]]
        k -= 1


def apply_controls(docs: dict[str, dict], controls: list[dict], removed) -> tuple[dict[str, dict], bool]:
    """Take the controls named in `removed` out of a copy of `docs`.

    Returns the changed documents and whether the agent's tool now trusts the model.
    """
    removed = list(removed)
    known = {c["id"] for c in controls}
    unknown = set(removed) - known
    if unknown:
        raise ValueError(f"unknown control {sorted(unknown)}")
    docs = copy.deepcopy(docs)
    careless = False
    for control in controls:
        if control["id"] not in removed:
            continue
        for edit in control["edits"]:
            apply_edit(docs, edit)
        if control.get("code") == "careful-tool":
            careless = True
    return docs, careless


def check_controls(data: dict, policies: dict[str, dict[str, dict]]) -> list[str]:
    """Problems with web/controls.json, as plain sentences. Empty means it is sound."""
    problems: list[str] = []
    fixed = policies["fixed"]
    if set(data) != {"note", "controls", "presets", "flows"}:
        problems.append(f"top-level keys are {sorted(data)}")
        return problems
    ids: list[str] = []
    for c in data["controls"]:
        cid = c.get("id", "?")
        ids.append(cid)
        if set(c) - {"id", "label", "what", "files", "edits", "code"} or {"id", "label", "what", "files", "edits"} - set(c):
            problems.append(f"control {cid}: wrong keys {sorted(c)}")
            continue
        if not re.fullmatch(r"[a-z]+(-[a-z]+)*", cid):
            problems.append(f"control {cid}: the id must be lower-case words joined by hyphens")
        if c.get("code") is not None and c["code"] not in CODES:
            problems.append(f"control {cid}: unknown code {c['code']!r}")
        touched = set()
        for e in c["edits"]:
            if e.get("file") not in fixed:
                problems.append(f"control {cid}: {e.get('file')} is not a file in policies/fixed")
                continue
            touched.add(e["file"])
            path = e.get("path")
            if not path or path[0] != "Statement" or not isinstance(path[1], int):
                problems.append(f"control {cid}: path {path} must start with Statement and a number")
                continue
            if e.get("op") not in ("delete", "set") or (e["op"] == "set") != ("value" in e):
                problems.append(f"control {cid}: edit {e} needs op delete, or op set with a value")
                continue
            try:
                trial = {e["file"]: copy.deepcopy(fixed[e["file"]])}
                apply_edit(trial, e)
            except (KeyError, IndexError, TypeError):
                problems.append(f"control {cid}: {e['file']} has nothing at {path}")
        if set(c["files"]) != touched:
            problems.append(f"control {cid}: files {sorted(c['files'])} do not match the files its edits touch {sorted(touched)}")
        if not c["edits"] and not c.get("code"):
            problems.append(f"control {cid}: it changes nothing")
    if len(ids) != len(set(ids)):
        problems.append("a control id is used twice")
    pids = []
    for p in data["presets"]:
        pids.append(p.get("id", "?"))
        if set(p) != {"id", "label", "remove", "leaks", "note"}:
            problems.append(f"preset {p.get('id')}: wrong keys {sorted(p)}")
            continue
        if set(p["remove"]) - set(ids) or len(p["remove"]) != len(set(p["remove"])):
            problems.append(f"preset {p['id']}: remove must list known control ids once each")
        if set(p["leaks"]) - ATTACKS or len(p["leaks"]) != len(set(p["leaks"])):
            problems.append(f"preset {p['id']}: leaks must list attack ids from {sorted(ATTACKS)}")
    if len(pids) != len(set(pids)):
        problems.append("a preset id is used twice")
    flow_ids = [f.get("id") for f in data["flows"]]
    if flow_ids != FLOW_IDS:
        problems.append(f"flows must be {FLOW_IDS} in that order, not {flow_ids}")
    for f in data["flows"]:
        fid = f.get("id")
        wanted = {"id", "what", "weak"} if str(fid).startswith("A") else {"id", "what"}
        if set(f) != wanted:
            problems.append(f"flow {fid}: keys must be {sorted(wanted)}, not {sorted(f)}")
            continue
        if any(not isinstance(v, str) or not v.strip() for v in f.values()):
            problems.append(f"flow {fid}: every value must be a sentence")
    return problems


def render() -> str:
    policies = load_policies()
    controls = load_controls()
    problems = check_controls(controls, policies)
    if problems:
        raise SystemExit("web/controls.json is not sound:\n  " + "\n  ".join(problems))
    data = {"policies": policies, "controls": controls["controls"], "presets": controls["presets"], "flows": controls["flows"]}
    body = json.dumps(data, indent=2, ensure_ascii=True)
    return (
        HEADER
        + "(function () {\n  \"use strict\";\n  const data = "
        + body.replace("\n", "\n  ")
        + ";\n  globalThis.CDL_DATA = data;\n  if (typeof module !== \"undefined\" && module.exports) module.exports = data;\n})();\n"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if web/data.js is out of date")
    args = parser.parse_args(argv)
    text = render()
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("web/data.js is out of date. Run: python scripts/make_web_data.py", file=sys.stderr)
            return 1
        print("web/data.js is current.")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
