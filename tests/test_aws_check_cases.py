"""Pin the evaluator's answers on the cases that were compared with AWS's policy simulator.

docs/aws-check/decisions-2026-12-25.json holds the decision the evaluator gave for each case
on Dec 25, 2026. The simulator gave the same decision on all 54 (docs/aws-simulator-check.md).
If this test fails, the evaluator changed on a case that was checked against AWS: decide on
purpose whether the change is right, and re-run the comparison before updating the file.
"""

import importlib.util
import json
from pathlib import Path

from lab.policy import Request, evaluate

CHECK_DIR = Path(__file__).resolve().parent.parent / "docs" / "aws-check"


def _cases():
    spec = importlib.util.spec_from_file_location("aws_check_cases", CHECK_DIR / "cases.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.cases


def test_evaluator_still_gives_the_decisions_checked_against_aws():
    recorded = json.loads((CHECK_DIR / "decisions-2026-12-25.json").read_text())
    cases = _cases()
    assert len(cases) == len(recorded) == 54
    for c in cases:
        got = evaluate(c["policies"], Request(action=c["action"], resource=c["resource"], context=c["context"])).effect
        assert got == recorded[c["name"]], c["name"]


def test_cases_use_only_sample_accounts_and_cover_all_three_decisions():
    recorded = json.loads((CHECK_DIR / "decisions-2026-12-25.json").read_text())
    assert set(recorded.values()) == {"Allow", "ImplicitDeny", "ExplicitDeny"}
    text = json.dumps(_cases())
    import re

    assert set(re.findall(r"\b\d{12}\b", text)) <= {"111111111111", "222222222222", "999999999999"}
