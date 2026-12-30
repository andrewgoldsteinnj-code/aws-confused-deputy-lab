"""Repo template checks (DECISIONS D10)."""
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = list((ROOT / ".github" / "workflows").glob("*.yml"))


def test_there_is_a_workflow():
    assert WORKFLOWS, "no workflow files"


def test_actions_pinned_to_full_sha():
    for wf in WORKFLOWS:
        for ref in re.findall(r"uses:\s*([^\s#]+)", wf.read_text()):
            assert re.search(r"@[0-9a-f]{40}$", ref), f"{wf.name}: {ref} is not SHA-pinned"


def test_workflow_token_is_read_only():
    for wf in WORKFLOWS:
        text = wf.read_text()
        assert re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", text, re.M), wf.name
        assert "write" not in text.split("jobs:")[0], wf.name


def test_codeowners_covers_sensitive_paths():
    text = (ROOT / ".github" / "CODEOWNERS").read_text()
    for path in ("/.github/", "/tests/", "/.claude/", "/lab/", "/policies/", "/web/"):
        assert re.search(rf"^{re.escape(path)}\s+@\S+", text, re.M), path


def test_dependabot_covers_pip_and_actions():
    text = (ROOT / ".github" / "dependabot.yml").read_text()
    for ecosystem in ("pip", "github-actions"):
        assert f'package-ecosystem: "{ecosystem}"' in text, ecosystem


def test_dev_requirements_pinned():
    for line in (ROOT / "requirements-dev.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            assert "==" in line, line


def test_no_secret_files_tracked():
    bad = [p for p in ROOT.rglob("*") if ".git" not in p.parts and (p.name.startswith(".env") or p.suffix in {".pem", ".key"})]
    assert not bad, bad


def test_security_policy_exists():
    text = (ROOT / "SECURITY.md").read_text()
    assert "## Reporting a problem" in text


def test_ci_runs_the_shared_appsec_pipeline():
    """DECISIONS D10: scans come from appsec-pipeline, pinned to a commit, with none turned off."""
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert re.search(r"uses: andrewgoldsteinnj-code/appsec-pipeline/\.github/workflows/appsec\.yml@[0-9a-f]{40}\b", ci)
    assert 'osv-lockfiles: "requirements-dev.txt"' in ci
    for off in ("secret-scan: false", "dependency-scan: false", "sast: false"):
        assert off not in ci, off


def test_local_check_script_is_present():
    """DECISIONS D10: scripts/check.sh runs the same stages as CI on a developer machine."""
    script = ROOT / "scripts" / "check.sh"
    assert script.is_file() and os.access(script, os.X_OK)
    settings = (ROOT / ".appsec-check.env").read_text()
    assert 'CHECK_TESTS="pytest"' in settings
    assert 'OSV_LOCKFILES="requirements-dev.txt"' in settings


def test_bare_pytest_can_import_the_lab():
    """Bare `pytest` (as the README, CI and the Stop hook run it) must find `lab` without PYTHONPATH.
    `python -m pytest` adds the repo root by itself; the `pytest` command does not."""
    assert 'pythonpath = ["."]' in (ROOT / "pyproject.toml").read_text()
