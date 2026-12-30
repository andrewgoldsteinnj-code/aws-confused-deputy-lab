"""Shared helpers for the tests of the browser page (web/). Not a test file.

`run_flows` runs the real Python lab with controls taken out of the fixed policy files, the same
way the page does, so the page's answers can be compared with it.
"""
from __future__ import annotations

import copy
import dataclasses
import importlib.util
import json
import shutil
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest import mock

from lab import attacks, world
from lab.agent import Broker

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
NODE = shutil.which("node")


def _load_make_web_data():
    spec = importlib.util.spec_from_file_location("make_web_data", ROOT / "scripts" / "make_web_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


make_web_data = _load_make_web_data()
POLICIES = make_web_data.load_policies()
CONTROLS = make_web_data.load_controls()
CONTROL_IDS = [c["id"] for c in CONTROLS["controls"]]


class Careless(Broker):
    """The fixed tool, made to pass the model's role and bucket to AWS.

    tests/test_web_parity.py checks this class is the one in tests/test_attacks.py.
    """

    def _run_fixed(self, tenant, call):
        if call.tool == "read_books" and "role_arn" in call.args:
            ts = self._tenant_session(tenant)
            reg = self.registry[tenant]
            s = self.cloud.assume_role(ts, call.args["role_arn"], "x", external_id=reg.external_id)
            return self.cloud.s3_get(s, call.args.get("bucket", reg.bucket), call.args["key"])
        return super()._run_fixed(tenant, call)


def edited_fixed(removed):
    """The fixed policy files with the named controls taken out, and whether the tool is careless."""
    return make_web_data.apply_controls(POLICIES["fixed"], CONTROLS["controls"], removed)


@contextmanager
def policies_patched(mode, docs, careless=False):
    """Make world.build(mode) read `docs` (file name to policy) in place of the policy files."""

    def load(m, name):
        if m == mode:
            return copy.deepcopy(docs[name])
        return json.loads((world.POLICY_DIR / m / name).read_text())

    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(world, "_load", load))
        if careless:
            stack.enter_context(mock.patch.object(attacks, "Broker", Careless))
        yield


def run_flows(mode, docs, careless=False):
    """All eight flows against `docs` (file name to policy) for `mode`, with each flow's trail."""
    out = []
    with policies_patched(mode, docs, careless):
        for flow in attacks.ALL:
            cloud = world.build(mode)
            r = flow(mode, cloud)
            out.append(
                {
                    "id": r.id,
                    "title": r.title,
                    "kind": r.kind,
                    "succeeded": r.succeeded,
                    "detail": r.detail,
                    "trail": [dataclasses.asdict(e) for e in cloud.trail],
                }
            )
    return out


def fixed_results(removed):
    docs, careless = edited_fixed(removed)
    return run_flows("fixed", docs, careless)


def leaks_and_breaks(results):
    leaks = {r["id"] for r in results if r["kind"] == "attack" and r["succeeded"]}
    broken = {r["id"] for r in results if r["kind"] == "normal" and not r["succeeded"]}
    return leaks, broken
