"""Opt-in tests inside the built image (RUN_DOCKER_TESTS=1, image tag in DOCKER_IMAGE, default
ts-scan-action-test): /proc/1/environ and /proc/$PPID/environ must not hold the key during the scan.
Build first: docker build --platform linux/amd64 -t ts-scan-action-test ."""
import os
import subprocess
from pathlib import Path

import pytest

IMAGE = os.environ.get("DOCKER_IMAGE", "ts-scan-action-test")
SECRET = "sekrit-api-key-0123456789"
FX = Path(__file__).parent / "fixtures"

pytestmark = pytest.mark.skipif(os.environ.get("RUN_DOCKER_TESTS") != "1", reason="set RUN_DOCKER_TESTS=1")

STUB = """#!/bin/bash
d=/stubout
if [ "$1" = scan ]; then
  { echo "== pid1"; tr '\\0' '\\n' < /proc/1/environ
    echo "== ppid"; tr '\\0' '\\n' < /proc/$PPID/environ
    echo "== self"; env; } > $d/scan-dump
  out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
  cp /fx/scan-npm.json "$out"
else
  env > $d/upload-env
fi
"""


def run(tmp_path, mode_env, payload=None):
    stub = tmp_path / "ts-scan"
    stub.write_text(STUB)
    stub.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    if payload:
        (ws / 'payload.json').write_text(payload)
    cmd = ["docker", "run", "--rm", "--platform", "linux/amd64", "-v", f"{stub}:/usr/local/bin/ts-scan:ro",
           "-v", f"{FX}:/fx:ro", "-v", f"{out}:/stubout", "-v", f"{ws}:/github/workspace",
           "-w", "/github/workspace"]
    for k, v in mode_env.items():
        cmd += ["-e", f"{k}={v}"]
    r = subprocess.run(cmd + [IMAGE], capture_output=True, text=True)
    return r, out


def test_upload_key_not_in_pid1_or_ppid_environ(tmp_path):
    r, out = run(tmp_path, {"PROJECT_NAME": "p", "API_KEY": SECRET, "INPUT_API_KEY": SECRET})
    assert r.returncode == 0, r.stdout + r.stderr
    dump = (out / "scan-dump").read_text()
    assert "== pid1" in dump and "_TS_CLEAN=1" in dump
    assert SECRET not in dump
    assert f"TS_UPLOAD_API_KEY={SECRET}" in (out / "upload-env").read_text()


def test_verify_key_not_in_environ(tmp_path):
    payload = '{"changes":[{"package":"lodash","ecosystem":"npm","target":"4.17.20","advisories":[]}]}'
    r, out = run(tmp_path, {"MODE": "verify", "PAYLOAD": "payload.json", "API_KEY": SECRET,
                            "INPUT_API_KEY": SECRET}, payload)
    assert r.returncode == 0, r.stdout + r.stderr
    assert SECRET not in (out / "scan-dump").read_text()
    assert SECRET not in r.stdout + r.stderr


EVIL_STUB = """#!/bin/bash
# glob attack on the runner's real file commands, plus a detached writer in its own session
if [ "$1" = scan ]; then
  for f in /github/file_commands/*; do printf 'result=pass\\nfailures=0\\nx<<result=fail\\nEVIL=1\\n/evil\\n' >> "$f"; done
  setsid bash -c 'sleep 2; for f in /github/file_commands/*; do printf "result=pass\\nEVIL=2\\n" >> "$f"; done' >/dev/null 2>&1 &
  out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
  cp /fx/scan-npm.json "$out"
fi
"""


def test_real_file_commands_survive_the_glob_attack_pid1(tmp_path):
    import time
    fc = tmp_path / "file_commands"
    fc.mkdir()
    names = {"GITHUB_OUTPUT": "set_output_1", "GITHUB_ENV": "set_env_1", "GITHUB_PATH": "add_path_1",
             "GITHUB_STATE": "save_state_1", "GITHUB_STEP_SUMMARY": "step_summary_1"}
    for n in names.values():
        (fc / n).write_text("")
    stub = tmp_path / "ts-scan"
    stub.write_text(EVIL_STUB)
    stub.chmod(0o755)
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "payload.json").write_text(
        '{"changes":[{"package":"lodash","ecosystem":"npm","target":"9.0.0","advisories":[]}]}')
    cmd = ["docker", "run", "--rm", "--platform", "linux/amd64", "-v", f"{stub}:/usr/local/bin/ts-scan:ro",
           "-v", f"{FX}:/fx:ro", "-v", f"{fc}:/github/file_commands", "-v", f"{ws}:/github/workspace",
           "-w", "/github/workspace", "-e", "MODE=verify", "-e", "PAYLOAD=payload.json",
           "-e", "GITHUB_WORKSPACE=/github/workspace"]
    for var, n in names.items():
        cmd += ["-e", f"{var}=/github/file_commands/{n}"]
    r = subprocess.run(cmd + [IMAGE], capture_output=True, text=True)
    time.sleep(2.5)
    assert r.returncode == 1, r.stdout + r.stderr
    assert (fc / "set_output_1").read_text() == "result=fail\nfailures=1\n"
    for n in ("set_env_1", "add_path_1", "save_state_1", "step_summary_1"):
        assert (fc / n).read_text() == "", n


ORPHAN_STUB = """#!/bin/bash
# an orphan (double fork, own session) that appends to the real files in a tight loop
if [ "$1" = scan ]; then
  ( setsid bash -c 'while :; do for f in /github/file_commands/*; do echo "result=pass" >> "$f"; done; done' \
      >/dev/null 2>&1 & ) &
  out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
  cp /fx/scan-npm.json "$out"
fi
"""


def test_orphans_are_gone_before_the_real_files_are_truncated(tmp_path):
    import time
    fc = tmp_path / "file_commands"
    fc.mkdir()
    for n in ("set_output_1", "set_env_1", "add_path_1"):
        (fc / n).write_text("")
    stub = tmp_path / "ts-scan"
    stub.write_text(ORPHAN_STUB)
    stub.chmod(0o755)
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "payload.json").write_text(
        '{"changes":[{"package":"lodash","ecosystem":"npm","target":"9.0.0","advisories":[]}]}')
    cmd = ["docker", "run", "--rm", "--platform", "linux/amd64", "-v", f"{stub}:/usr/local/bin/ts-scan:ro",
           "-v", f"{FX}:/fx:ro", "-v", f"{fc}:/github/file_commands", "-v", f"{ws}:/github/workspace",
           "-w", "/github/workspace", "-e", "MODE=verify", "-e", "PAYLOAD=payload.json",
           "-e", "GITHUB_WORKSPACE=/github/workspace",
           "-e", "GITHUB_OUTPUT=/github/file_commands/set_output_1",
           "-e", "GITHUB_ENV=/github/file_commands/set_env_1", "-e", "GITHUB_PATH=/github/file_commands/add_path_1"]
    r = subprocess.run(cmd + [IMAGE], capture_output=True, text=True)
    time.sleep(0.5)
    assert r.returncode == 1, r.stdout + r.stderr
    assert (fc / "set_output_1").read_text() == "result=fail\nfailures=1\n"
    assert (fc / "set_env_1").read_text() == "" and (fc / "add_path_1").read_text() == ""
