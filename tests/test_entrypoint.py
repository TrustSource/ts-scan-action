"""Shell-level tests of entrypoint.sh with a stub `ts-scan` on PATH (no network, no real scan)."""
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
FX = Path(__file__).parent / "fixtures"
SECRET = "sekrit-api-key-0123456789"

STUB = """#!/bin/bash
# records argv and the key variable, never the key itself
echo "$@" >> "$STUB_LOG"
echo "KEYENV=${TS_UPLOAD_API_KEY:-}" >> "$STUB_LOG.env"
env > "$STUB_LOG.env.$1"
if [ "$1" = scan ]; then
  [ -n "${STUB_SCAN_FAIL:-}" ] && exit 3
  out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
  [ -n "${STUB_SCAN_NOFILE:-}" ] || cp "$STUB_SCAN_JSON" "$out"
fi
exit 0
"""


@pytest.fixture
def env(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = bindir / "ts-scan"
    stub.write_text(STUB)
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    work = tmp_path / "ws"
    work.mkdir()
    e = {"PATH": f"{bindir}:{os.environ['PATH']}", "ACTION_DIR": str(ROOT),
         "SCAN_FILE": str(tmp_path / "scan.json"), "STUB_LOG": str(tmp_path / "stub.log"),
         "STUB_SCAN_JSON": str(FX / "scan-npm.json"), "GITHUB_OUTPUT": str(tmp_path / "out"),
         "PYTHON": sys.executable, "GITHUB_SHA": "deadbeef1234", "GITHUB_REF_NAME": "main",
         "HOME": str(tmp_path)}
    return e, work, tmp_path


def run(env, **extra):
    e, work, tmp = env
    r = subprocess.run(["/bin/bash", str(ROOT / "entrypoint.sh")], cwd=work, env={**e, **extra},
                       capture_output=True, text=True)
    out = Path(e["GITHUB_OUTPUT"])
    outputs = dict(l.split("=", 1) for l in out.read_text().split()) if out.exists() else {}
    log = Path(e["STUB_LOG"]).read_text().splitlines() if Path(e["STUB_LOG"]).exists() else []
    return r, outputs, log, tmp


def test_first_line_has_version(env):
    r, *_ = run(env, MODE="upload")
    version = (ROOT / "VERSION").read_text().strip()
    assert r.stdout.splitlines()[0] == f"Triggered action by: GitHub Actions, Starting at ver {version}"


def test_upload_default_mode_scan_then_upload_with_sha(env):
    r, _, log, _ = run(env, PROJECT_NAME="my-project", API_KEY=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    assert log[0].startswith("scan --tag deadbeef1234 --branch main -o ")
    assert log[1].startswith("upload --project-name my-project ")


def test_upload_key_only_via_env_never_argv_or_log(env):
    r, _, log, tmp = run(env, PROJECT_NAME="my-project", API_KEY=SECRET)
    assert not any(SECRET in l for l in log), "key on a command line"
    assert "--api-key" not in " ".join(log)
    assert SECRET not in r.stdout and SECRET not in r.stderr
    assert f"KEYENV={SECRET}" in (tmp / "stub.log.env").read_text().splitlines()


def test_key_absent_from_scan_environment_present_for_upload(env):
    e, work, tmp = env
    r, _, log, _ = run(env, PROJECT_NAME="p", API_KEY=SECRET, INPUT_API_KEY=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    scan_env = (tmp / "stub.log.env.scan").read_text()
    assert SECRET not in scan_env, "key visible to the scan (npm/mvn run on untrusted code)"
    assert "API_KEY" not in scan_env
    assert f"TS_UPLOAD_API_KEY={SECRET}" in (tmp / "stub.log.env.upload").read_text()


def test_verify_key_absent_from_scan_environment(env):
    e, work, tmp = env
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), API_KEY=SECRET, INPUT_API_KEY=SECRET,
                   TS_UPLOAD_API_KEY=SECRET)
    assert r.returncode == 0
    assert SECRET not in (tmp / "stub.log.env.scan").read_text()


def test_verify_payload_outside_workspace_is_inconclusive(env):
    e, work, tmp = env
    (tmp / "outside.json").write_text((work / payload(tmp, "4.17.20")).read_text())
    r, o, *_ = run(env, MODE="verify", PAYLOAD="../outside.json", GITHUB_WORKSPACE=str(work))
    assert r.returncode == 2 and o["result"] == "inconclusive"
    r, o, *_ = run(env, MODE="verify", PAYLOAD="payload.json", GITHUB_WORKSPACE=str(work))
    assert r.returncode == 0


def test_verify_crash_of_checker_is_inconclusive(env):
    e, work, tmp = env
    (tmp / "crash").write_text("#!/bin/sh\nexit 139\n")
    (tmp / "crash").chmod(0o755)
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), PYTHON=str(tmp / "crash"))
    assert r.returncode == 2 and o["result"] == "inconclusive"


def test_upload_explicit_tag_and_branch(env):
    _, _, log, _ = run(env, PROJECT_NAME="p", API_KEY=SECRET, TAG="v1", BRANCH="dev")
    assert log[0].startswith("scan --tag v1 --branch dev ")


def test_upload_requires_project_and_key(env):
    r, *_ = run(env, API_KEY=SECRET)
    assert r.returncode == 1 and "project_name is required" in r.stdout
    r, *_ = run(env, PROJECT_NAME="p")
    assert r.returncode == 1 and "api_key is required" in r.stdout


def test_upload_scan_failure_fails(env):
    r, _, log, _ = run(env, PROJECT_NAME="p", API_KEY=SECRET, STUB_SCAN_FAIL="1")
    assert r.returncode != 0 and not any(l.startswith("upload") for l in log)


def test_unknown_mode(env):
    r, *_ = run(env, MODE="bogus")
    assert r.returncode == 1


def payload(tmp, target):
    p = tmp / "ws" / "payload.json"
    p.write_text('{"changes":[{"package":"lodash","ecosystem":"npm","installed":"4.17.20",'
                 f'"target":"{target}","targetMax":null,"advisories":[]}}]}}')
    return "payload.json"


def test_verify_pass_no_key_no_upload(env):
    e, work, tmp = env
    r, o, log, _ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), API_KEY=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    assert o == {"result": "pass", "failures": "0"}
    assert len(log) == 1 and log[0].startswith("scan ") and "--tag" not in log[0]
    assert "KEYENV=" in (tmp / "stub.log.env").read_text().splitlines()  # key not forwarded


def test_verify_without_key_input(env):
    e, work, tmp = env
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), API_KEY="", PROJECT_NAME="")
    assert r.returncode == 0 and o["result"] == "pass"


def test_verify_fail_exit_1(env):
    e, work, tmp = env
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.21"))
    assert r.returncode == 1 and o == {"result": "fail", "failures": "1"}
    assert "lodash" in r.stdout and "below-target" in r.stdout


@pytest.mark.parametrize("extra", [
    {"STUB_SCAN_FAIL": "1"}, {"STUB_SCAN_NOFILE": "1"}, {"STUB_SCAN_JSON": "@garbage"}])
def test_verify_scan_problems_are_inconclusive(env, extra):
    e, work, tmp = env
    (tmp / "garbage").write_text("not json")
    extra = {k: (str(tmp / "garbage") if v == "@garbage" else v) for k, v in extra.items()}
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), **extra)
    assert r.returncode == 2 and o["result"] == "inconclusive"


def test_verify_missing_payload_is_inconclusive(env):
    r, o, *_ = run(env, MODE="verify", PAYLOAD="nope.json")
    assert r.returncode == 2 and o["result"] == "inconclusive"
    r, o, *_ = run(env, MODE="verify")
    assert r.returncode == 2
