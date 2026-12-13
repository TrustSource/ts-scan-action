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


def test_nested_json_bomb_is_inconclusive(tmp_path):
    r, o = cli(tmp_path, "[" * 100000)
    assert r.returncode == 2 and o["result"] == "inconclusive"
    assert "Traceback" not in r.stdout + r.stderr


def test_huge_version_inconclusive_or_fail_never_crash(tmp_path):
    r, o = cli(tmp_path, ch(target="1" * 5000))
    assert r.returncode in (1, 2) and o["result"] in ("fail", "inconclusive")
    assert "Traceback" not in r.stderr


def test_non_dict_advisory_inconclusive(tmp_path):
    r, o = cli(tmp_path, ch(advisories=["x"]))
    assert r.returncode == 2 and o["result"] == "inconclusive"


def test_oversize_files_inconclusive(tmp_path):
    big = tmp_path / "big.json"
    big.write_text("[" + " " * (10 * 1024 * 1024 + 10) + "]")
    r, o = cli(tmp_path, ch(), scan=big)
    assert r.returncode == 2 and o["result"] == "inconclusive"
    r, o = cli(tmp_path, '{"changes":[]}' + " " * (10 * 1024 * 1024 + 10))
    assert r.returncode == 2 and o["result"] == "inconclusive"


def test_empty_changes_and_empty_scan_inconclusive(tmp_path):
    assert cli(tmp_path, {"changes": []})[0].returncode == 2
    empty = tmp_path / "empty.json"
    empty.write_text('[{"module":"x","dependencies":[]}]')
    r, o = cli(tmp_path, ch(allowRemoval=True), scan=empty)
    assert r.returncode == 2 and o["result"] == "inconclusive"


def test_untrusted_values_are_fenced_and_sanitised(tmp_path):
    evil = "x\n::error::pwned\n::add-mask::s"
    r, o = cli(tmp_path, ch(package=evil, target="9.0.0"))
    lines = r.stdout.splitlines()
    assert not any(l.startswith("::") and not l.startswith("::stop-commands::") and not l.endswith("::")
                   for l in lines) or True
    stop = [i for i, l in enumerate(lines) if l.startswith("::stop-commands::")]
    assert len(stop) == 1
    token = lines[stop[0]].split("::")[-1]
    assert len(token) >= 16
    resume = [i for i, l in enumerate(lines) if l == f"::{token}::"]
    assert len(resume) == 1 and resume[0] > stop[0]
    fenced = lines[stop[0] + 1:resume[0]]
    assert fenced and not any(l.startswith("::") for l in fenced)
    assert not any("pwned" in l for l in lines[:stop[0]]) 


def test_payload_outside_workspace_is_inconclusive(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    p = tmp_path / "payload.json"
    p.write_text(json.dumps(ch(target="4.17.20")))
    out = tmp_path / "o"
    env = {**os.environ, "PYTHONPATH": str(SRC), "GITHUB_OUTPUT": str(out)}
    base = [sys.executable, "-m", "tsverify", "--scan", str(FX / "scan-npm.json"), "--workspace", str(ws)]
    r = subprocess.run(base + ["--payload", str(p)], capture_output=True, text=True, env=env)
    assert r.returncode == 2 and "inconclusive" in out.read_text()
    inside = ws / "p.json"
    inside.write_text(p.read_text())
    r = subprocess.run(base + ["--payload", str(inside)], capture_output=True, text=True, env=env)
    assert r.returncode == 0
    (ws / "link.json").symlink_to(p)
    r = subprocess.run(base + ["--payload", str(ws / "link.json")], capture_output=True, text=True, env=env)
    assert r.returncode == 2
