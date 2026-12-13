"""CLI exit codes and $GITHUB_OUTPUT of `python -m tsverify`."""
import json
import os
import subprocess
import sys
from pathlib import Path

FX = Path(__file__).parent / "fixtures"
SRC = Path(__file__).parent.parent


def cli(tmp_path, payload, scan=FX / "scan-npm.json"):
    p = tmp_path / "payload.json"
    p.write_text(payload if isinstance(payload, str) else json.dumps(payload))
    out = tmp_path / "gh_output"
    env = {**os.environ, "PYTHONPATH": str(SRC), "GITHUB_OUTPUT": str(out)}
    r = subprocess.run([sys.executable, "-m", "tsverify", "--payload", str(p), "--scan", str(scan)],
                       capture_output=True, text=True, env=env)
    outputs = dict(l.split("=", 1) for l in out.read_text().split()) if out.exists() else {}
    return r, outputs


def ch(**kw):
    c = {"package": "lodash", "ecosystem": "npm", "installed": "4.17.20", "target": "4.17.21",
         "targetMax": None, "advisories": []}
    c.update(kw)
    return {"changes": [c]}


def test_exit_0_pass(tmp_path):
    r, o = cli(tmp_path, ch(target="4.17.20"))
    assert r.returncode == 0 and o == {"result": "pass", "failures": "0"}


def test_exit_1_fail_lists_change(tmp_path):
    r, o = cli(tmp_path, ch())
    assert r.returncode == 1 and o == {"result": "fail", "failures": "1"}
    assert "lodash" in r.stdout and "below-target" in r.stdout and "4.17.20" in r.stdout


def test_exit_2_bad_scan(tmp_path):
    r, o = cli(tmp_path, ch(), scan=tmp_path / "nope.json")
    assert r.returncode == 2 and o["result"] == "inconclusive"


def test_exit_2_bad_payload(tmp_path):
    r, o = cli(tmp_path, "{broken")
    assert r.returncode == 2 and o["result"] == "inconclusive"
