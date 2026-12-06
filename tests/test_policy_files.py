"""The policy files are the deliverable a reader copies, so check their shape."""

import json
import re
from pathlib import Path

import pytest

from lab.world import MODES, POLICY_DIR

FILES = sorted(POLICY_DIR.glob("*/*.json"))
SAMPLE_ACCOUNTS = {"111111111111", "222222222222", "333333333333", "444444444444"}


def test_both_modes_have_policies():
    for m in MODES:
        assert list((POLICY_DIR / m).glob("*.json")), m


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_policy_shape(path: Path):
    doc = json.loads(path.read_text())
    assert doc["Version"] == "2012-10-17"
    assert isinstance(doc["Statement"], list) and doc["Statement"]
    for s in doc["Statement"]:
        assert s["Effect"] in ("Allow", "Deny")
        assert s.get("Sid"), "every statement names its rule"
        assert re.fullmatch(r"[A-Za-z0-9]+", s["Sid"]), "IAM Sids are alphanumeric"
        if path.name.endswith(".trust.json"):
            assert "Principal" in s and "Resource" not in s
        else:
            assert "Resource" in s and "Principal" not in s


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_only_sample_account_ids(path: Path):
    ids = set(re.findall(r"\b\d{12}\b", path.read_text()))
    assert ids <= SAMPLE_ACCOUNTS, ids - SAMPLE_ACCOUNTS


def test_fixed_cross_account_trust_always_has_a_condition():
    for path in (POLICY_DIR / "fixed").glob("*.trust.json"):
        for s in json.loads(path.read_text())["Statement"]:
            if "AWS" in s["Principal"] or s["Principal"].get("Service") == "bedrock.amazonaws.com":
                assert s.get("Condition"), path.name
