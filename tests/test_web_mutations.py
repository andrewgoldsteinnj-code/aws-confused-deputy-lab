"""The list of deliberate mistakes in scripts/mutate_web_copy.py still fits web/lab.js (DECISIONS D11).

Running the list takes about a minute and needs node, so it is not part of pytest. These checks are
cheap: if web/lab.js is reworded so that an edit no longer applies, the script would stop or skip
a mistake without anyone noticing, so the test fails first.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAB_JS = (ROOT / "web" / "lab.js").read_text(encoding="utf-8")


def _load():
    spec = importlib.util.spec_from_file_location("mutate_web_copy", ROOT / "scripts" / "mutate_web_copy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mutate = _load()


def test_every_edit_applies_to_the_copy_exactly_once():
    bad = [label for label, old, _ in mutate.MUTATIONS if LAB_JS.count(old) != 1]
    assert not bad, bad


def test_every_edit_changes_something_and_has_its_own_name():
    labels = [label for label, _, _ in mutate.MUTATIONS]
    assert len(labels) == len(set(labels))
    assert all(old != new for _, old, new in mutate.MUTATIONS)
    assert len(labels) >= 40


def test_the_edits_the_check_may_miss_are_listed_with_a_reason():
    labels = {label for label, _, _ in mutate.MUTATIONS}
    assert set(mutate.EQUIVALENT) <= labels
    assert all(len(reason) > 20 for reason in mutate.EQUIVALENT.values())
    assert len(mutate.EQUIVALENT) <= 3, "a long list of allowed misses means the comparison is weak"


def test_the_script_has_no_dashes():
    text = (ROOT / "scripts" / "mutate_web_copy.py").read_text(encoding="utf-8")
    assert "\u2014" not in text and "\u2013" not in text
