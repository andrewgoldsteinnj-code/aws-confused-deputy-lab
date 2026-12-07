"""Run the real lab and write what happened to session.json (the recorder replays it as a terminal).

    python demo/build/capture.py        (from the repo root; standard library plus pytest for the test count)

Every table row, log line and policy shown in the video comes from this run or from the policies/ folder.
This is the lab's model of AWS, not AWS.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from lab.attacks import a2_registered_victim_role, run_all  # noqa: E402
from lab.world import MODES, build  # noqa: E402


def short(arn: str) -> str:
    p = arn.split(":", 5)
    if len(p) < 6:
        return arn
    return (p[4] + " " if p[4] else "") + p[5]


def trail(mode: str):
    cloud = build(mode)
    result = a2_registered_victim_role(mode, cloud)
    events = [{"n": e.event_id, "name": e.event_name, "caller": short(e.caller), "target": short(e.target), "error": e.error}
              for e in cloud.trail]
    return {"succeeded": result.succeeded, "detail": result.detail, "events": events}


def main() -> None:
    out = {"modes": list(MODES)}
    out["results"] = {m: [{"id": r.id, "title": r.title, "kind": r.kind, "succeeded": r.succeeded, "detail": r.detail}
                          for r in run_all(m)] for m in MODES}
    out["a2"] = {m: trail(m) for m in MODES}
    out["table"] = subprocess.run([sys.executable, "-m", "lab"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.rstrip().splitlines()
    out["policy"] = {m: json.loads((ROOT / "policies" / m / "tenant-alder-reader.trust.json").read_text()) for m in MODES}
    t = subprocess.run([sys.executable, "-m", "pytest"], cwd=ROOT, capture_output=True, text=True, timeout=300)
    last = t.stdout.strip().splitlines()[-1]
    m = re.search(r"(\d+) passed", last)
    out["tests"] = {"line": last, "passed": int(m.group(1)) if m else 0, "code": t.returncode}
    (ROOT / "demo" / "build" / "session.json").write_text(json.dumps(out, indent=1) + "\n")
    print("captured:", len(out["table"]), "table lines;", last)


if __name__ == "__main__":
    main()
