"""The in-browser page stays offline and safe, and its own helper code matches the lab (DECISIONS D11).

The page is static files. The first checks read them as text and fail if one starts loading something
from outside, building HTML from text, storing anything, or running code the security policy would
not allow. They need no browser and no network. The last one runs web/explain-check.js with node and
compares what the page's helpers say with the Python lab, for every combination of controls.
"""
from __future__ import annotations

import json
import re
import subprocess

import pytest

from tests import web_support as ws
from tests.web_support import CONTROL_IDS, NODE, POLICIES, WEB

PAGE = (WEB / "index.html").read_text(encoding="utf-8")
APP = (WEB / "app.js").read_text(encoding="utf-8")
SHIPPED_JS = [WEB / "data.js", WEB / "lab.js", WEB / "explain.js", WEB / "app.js"]  # the *-check.js files are run by node, not loaded
PAGE_FILES = [WEB / "index.html", WEB / "style.css", *SHIPPED_JS]

needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def test_the_security_policy_blocks_everything_the_page_does_not_need():
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', PAGE).group(1)
    directives = {d.split()[0]: d.split()[1:] for d in csp.split("; ")}
    assert directives["default-src"] == ["'none'"]
    assert directives["connect-src"] == ["'none'"]
    assert directives["script-src"] == ["'self'"]
    assert directives["style-src"] == ["'self'"]
    assert directives["base-uri"] == ["'none'"]
    assert directives["form-action"] == ["'none'"]
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp


def test_no_script_style_or_event_handler_is_written_inline():
    assert not re.search(r"<script(?![^>]*\ssrc=)[^>]*>\s*\S", PAGE), "an inline script body"
    assert "<style" not in PAGE and not re.search(r"\sstyle=", PAGE)
    assert not re.search(r"\son[a-z]+\s*=", PAGE), "an inline event handler"


def test_scripts_and_styles_come_from_this_folder_in_order():
    scripts = re.findall(r'<script src="([^"]+)"', PAGE)
    assert scripts == ["data.js", "lab.js", "explain.js", "app.js"]
    sheets = re.findall(r'<link rel="stylesheet" href="([^"]+)"', PAGE)
    assert sheets == ["style.css"]
    for name in scripts + sheets:
        assert (WEB / name).is_file() and "/" not in name and ":" not in name, name


def test_the_page_uses_no_network_storage_or_ways_to_build_html_from_text():
    banned = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"",
              "fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "localStorage", "sessionStorage",
              "indexedDB", "document.cookie", "importScripts", "import(", "window.open", "location.", "postMessage")
    for path in SHIPPED_JS:
        text = path.read_text(encoding="utf-8")
        for word in banned:
            assert word not in text, f"{path.name} uses {word}"


def test_the_page_script_never_sets_a_link_a_source_a_style_or_a_handler():
    # Attributes go in with setAttribute through `el`. These are the ones that could load or run something.
    for key in ("href", "src", "style", "srcdoc", "formaction", "action"):
        assert not re.search(rf'\bel\("[a-z0-9]+", \{{[^}}]*\b{key}\b\s*:', APP), key
    assert not re.search(r'\bel\("[a-z0-9]+", \{[^}]*\bon[a-z]+\s*:', APP)
    assert not re.search(r'setAttribute\(\s*["\'](?:on|href|src|style)', APP)


def test_nothing_in_the_scripts_or_styles_names_an_address_to_load():
    for path in SHIPPED_JS:
        for found in re.findall(r"https?://[^\"'\s]*", path.read_text(encoding="utf-8")):
            raise AssertionError(f"{path.name} names {found}")
    # The page names one real address: the link to the code. Nothing else in the HTML may.
    outside = re.sub(r"<a [^>]*>", "", PAGE)
    assert not re.search(r"https?://", outside)
    css = (WEB / "style.css").read_text(encoding="utf-8")
    assert "@import" not in css and "url(" not in css


def test_every_id_the_script_uses_is_on_the_page_once():
    ids = re.findall(r'\sid="([^"]+)"', PAGE)
    assert len(ids) == len(set(ids)), "an id is used twice"
    used = set(re.findall(r'\$\("([a-z0-9-]+)"\)', APP))
    assert used, "found no ids in app.js"
    assert used <= set(ids), sorted(used - set(ids))
    for target in re.findall(r'\sfor="([^"]+)"|aria-labelledby="([^"]+)"', PAGE):
        assert any(t in ids for t in target if t), target


def test_the_page_says_what_it_is_and_what_it_cannot_do():
    text = " ".join(PAGE.split())
    for line in ("The page runs a JavaScript copy of the lab's policy checker in your browser",
                 "No server runs, nothing leaves your browser, and no AWS account is involved",
                 "this is a model of AWS, not AWS", "54 identity-policy cases", "did not cover trust policies",
                 "The agent's model is a script that copies any role, bucket or report path it reads",
                 "This page is a JavaScript copy of the Python", "more than 20,000 inputs",
                 "Every account, company, bucket and ID here is a made-up sample", "Built with Claude Code"):
        assert line in text, line


def test_plain_writing_in_the_page_files():
    for path in PAGE_FILES + [WEB / "README.md", WEB / "controls.json"]:
        text = path.read_text(encoding="utf-8")
        assert "\u2014" not in text and "\u2013" not in text, f"{path.name} has a dash that is not a hyphen"


def test_the_page_files_are_plain_ascii():
    """The JavaScript copy treats text as code points, so the page data stays ASCII, like the policy files."""
    for path in (WEB / "data.js", WEB / "lab.js", WEB / "explain.js"):
        path.read_text(encoding="utf-8").encode("ascii")


@needs_node
def test_the_hints_and_diffs_the_page_shows_match_the_lab_for_every_combination():
    done = subprocess.run([NODE, str(WEB / "explain-check.js")], capture_output=True, text=True, check=True)
    rows = json.loads(done.stdout)
    assert len(rows) == 2 ** len(CONTROL_IDS)
    for row in rows:
        removed = row["removed"]
        leaks, broken = ws.leaks_and_breaks(ws.fixed_results(removed))
        assert sorted(row["leaks"]) == sorted(leaks), removed
        assert sorted(row["broken"]) == sorted(broken), removed
        expected = {}
        for attack in sorted(leaks):
            expected[attack] = [
                c for c in removed
                if attack not in ws.leaks_and_breaks(ws.fixed_results([x for x in removed if x != c]))[0]
            ]
        assert row["fixers"] == expected, removed
        docs, _ = ws.edited_fixed(removed)
        for name, info in row["files"].items():
            assert info["adds_up"], (removed, name)
            assert info["changed"] == (docs[name] != POLICIES["fixed"][name]), (removed, name)
