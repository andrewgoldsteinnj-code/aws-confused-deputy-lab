"""The six controls the page lets you take out (web/controls.json) do what the page says they do.

These tests run the real Python lab, not the JavaScript copy. tests/test_web_parity.py shows the
page agrees with it. Together they back the claims on the page: which attack comes back when,
and that no normal use breaks. Needs no node.
"""
from __future__ import annotations

import copy
import functools
import itertools

import pytest

from lab import attacks, world
from tests import web_support as ws
from tests.web_support import CONTROLS, CONTROL_IDS, POLICIES, make_web_data

ATTACK_IDS = ["A1", "A2", "A3", "A4", "A5"]
NORMAL_IDS = ["N1", "N2", "N3"]
FILES = set(POLICIES["fixed"])


@functools.lru_cache(maxsize=None)
def outcome(removed: frozenset):
    """(attacks that get through, normal uses that break) with these controls taken out of the fixed setup."""
    return ws.leaks_and_breaks(ws.fixed_results(sorted(removed)))


def subsets():
    for size in range(len(CONTROL_IDS) + 1):
        for combo in itertools.combinations(CONTROL_IDS, size):
            yield frozenset(combo)


# ---- the controls file -------------------------------------------------------------------------

def test_the_controls_file_is_sound():
    assert make_web_data.check_controls(CONTROLS, POLICIES) == []


def test_there_are_six_controls_and_each_has_a_plain_sentence_for_the_page():
    controls = CONTROLS["controls"]
    assert [c["id"] for c in controls] == ["external-id", "tenant-tag", "report-scope", "bedrock-account", "bedrock-arn", "careful-tool"]
    for c in controls:
        assert c["label"].strip() and c["what"].strip()
        assert "\u2014" not in c["label"] + c["what"] and "\u2013" not in c["label"] + c["what"]


def test_every_flow_has_a_sentence_for_the_page_and_the_ids_are_the_labs():
    ids = [r["id"] for r in ws.run_flows("fixed", POLICIES["fixed"])]
    assert [f["id"] for f in CONTROLS["flows"]] == ids == ATTACK_IDS + NORMAL_IDS
    for f in CONTROLS["flows"]:
        assert ("weak" in f) == f["id"].startswith("A")
        for value in f.values():
            assert "\u2014" not in value and "\u2013" not in value


@pytest.mark.parametrize(
    "change, expected",
    [
        (lambda d: d["controls"][0]["edits"][0].update(file="nothing.json"), "is not a file in policies/fixed"),
        (lambda d: d["controls"][0]["edits"][0].update(path=["Statement", 0, "Condition", "StringEquals", "nope"]), "has nothing at"),
        (lambda d: d["controls"][0]["edits"][0].update(path=["Condition"]), "must start with Statement"),
        (lambda d: d["controls"][0]["edits"][0].update(op="set"), "needs op delete"),
        (lambda d: d["controls"][0].update(files=["tenant-alder-reader.trust.json"]), "do not match the files its edits touch"),
        (lambda d: d["controls"][1].update(id="external-id"), "used twice"),
        (lambda d: d["controls"][0].update(id="External_ID"), "lower-case words"),
        (lambda d: d["controls"][5].update(code="mystery"), "unknown code"),
        (lambda d: d["controls"][0].update(edits=[], files=[]), "changes nothing"),
        (lambda d: d["presets"][0].update(remove=["nope"]), "known control ids"),
        (lambda d: d["presets"][0].update(leaks=["A9"]), "attack ids"),
        (lambda d: d["presets"][1].update(id=d["presets"][0]["id"]), "used twice"),
        (lambda d: d.pop("note"), "top-level keys"),
        (lambda d: d["flows"].pop(), "flows must be"),
        (lambda d: d["flows"][0].pop("weak"), "keys must be"),
        (lambda d: d["flows"][7].update(weak="x"), "keys must be"),
        (lambda d: d["flows"][2].update(what=" "), "must be a sentence"),
    ],
)
def test_the_check_notices_a_broken_controls_file(change, expected):
    broken = copy.deepcopy(CONTROLS)
    change(broken)
    problems = make_web_data.check_controls(broken, POLICIES)
    assert any(expected in p for p in problems), (expected, problems)


# ---- what the applier does to the policy files ----------------------------------------------------

def test_taking_nothing_out_changes_nothing():
    docs, careless = ws.edited_fixed([])
    assert docs == POLICIES["fixed"] and careless is False


def test_the_applier_never_changes_what_it_was_given():
    before = copy.deepcopy(POLICIES)
    ws.edited_fixed(CONTROL_IDS)
    assert POLICIES == before


def test_each_control_changes_only_the_files_it_lists():
    for c in CONTROLS["controls"]:
        docs, careless = ws.edited_fixed([c["id"]])
        changed = {name for name in FILES if docs[name] != POLICIES["fixed"][name]}
        assert changed == set(c["files"]), (c["id"], changed)
        assert careless is (c.get("code") == "careful-tool")


def test_taking_out_the_last_condition_removes_the_empty_condition_block():
    both, _ = ws.edited_fixed(["bedrock-account", "bedrock-arn"])
    assert "Condition" not in both["bedrock-agent-role.trust.json"]["Statement"][0]
    one, _ = ws.edited_fixed(["bedrock-arn"])
    assert list(one["bedrock-agent-role.trust.json"]["Statement"][0]["Condition"]) == ["StringEquals"]
    both_customer, _ = ws.edited_fixed(["external-id", "tenant-tag"])
    for name in ("tenant-alder-reader.trust.json", "tenant-birch-reader.trust.json"):
        assert "Condition" not in both_customer[name]["Statement"][0]


def test_an_unknown_control_is_refused():
    with pytest.raises(ValueError):
        ws.edited_fixed(["nope"])


def test_a_set_edit_only_replaces_a_value_that_is_there():
    with pytest.raises(KeyError):
        make_web_data.apply_edit(
            copy.deepcopy(POLICIES["fixed"]),
            {"file": "vendor-tenant-session.json", "op": "set", "path": ["Statement", 0, "Nope"], "value": "x"},
        )


# ---- the claims the page makes ---------------------------------------------------------------------

def test_the_weak_setup_leaks_all_five_attacks_and_still_serves_normal_uses():
    results = ws.run_flows("vulnerable", POLICIES["vulnerable"])
    leaks, broken = ws.leaks_and_breaks(results)
    assert sorted(leaks) == ATTACK_IDS and not broken
    assert [r["id"] for r in results] == ATTACK_IDS + NORMAL_IDS


def test_the_fixed_setup_with_everything_in_place_blocks_all_five_and_serves_normal_uses():
    leaks, broken = outcome(frozenset())
    assert not leaks and not broken


def test_the_patched_run_gives_the_same_answers_as_running_the_lab_directly():
    patched = ws.run_flows("fixed", POLICIES["fixed"])
    direct = [flow("fixed", world.build("fixed")) for flow in attacks.ALL]
    assert [(r["id"], r["succeeded"], r["detail"]) for r in patched] == [(r.id, r.succeeded, r.detail) for r in direct]


@pytest.mark.parametrize("preset", CONTROLS["presets"], ids=lambda p: p["id"])
def test_each_preset_brings_back_exactly_the_attacks_it_says(preset):
    leaks, broken = outcome(frozenset(preset["remove"]))
    assert sorted(leaks) == sorted(preset["leaks"]), preset["id"]
    assert not broken, preset["id"]


def test_every_attack_comes_back_with_the_right_controls_out():
    """Each of A1 to A5 is stopped by at least one control the page can remove."""
    seen = set()
    for removed in subsets():
        seen |= outcome(removed)[0]
    assert seen == set(ATTACK_IDS)


def test_taking_controls_out_never_stops_an_attack_and_never_breaks_a_normal_use():
    """More controls out can only let more through. Checked over all 64 combinations."""
    table = {removed: outcome(removed) for removed in subsets()}
    assert len(table) == 64
    for small, (small_leaks, small_broken) in table.items():
        assert not small_broken, sorted(small)
        for big, (big_leaks, _) in table.items():
            if small <= big:
                assert small_leaks <= big_leaks, (sorted(small), sorted(big))


def test_only_the_tenant_tag_and_the_report_scope_stop_an_attack_by_themselves():
    """The page says most controls overlap: take one out and another still stops the attack."""
    alone = {cid: sorted(outcome(frozenset([cid]))[0]) for cid in CONTROL_IDS}
    assert alone == {
        "external-id": [],
        "tenant-tag": ["A4"],
        "report-scope": ["A3"],
        "bedrock-account": [],
        "bedrock-arn": [],
        "careful-tool": [],
    }
