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
