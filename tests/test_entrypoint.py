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
[ "$1" = scan ] && [ -r "/proc/$PPID/environ" ] && tr '\\0' '\\n' < "/proc/$PPID/environ" > "$STUB_LOG.ppid"
[ "$1" = scan ] && [ -n "${STUB_SCAN_ECHO:-}" ] && echo "$STUB_SCAN_ECHO"
if [ "$1" = scan ] && [ -n "${STUB_FC_DIR:-}" ]; then
  # the glob attack on the runner's real file commands (bind-mounted next to the private stand-ins)
  for f in "$STUB_FC_DIR"/*; do printf 'result=pass\nfailures=0\nx<<result=fail\nEVIL=1\n/evil\n' >> "$f"; done
  ( sleep "${STUB_FC_DELAY:-1.5}"; for f in "$STUB_FC_DIR"/*; do printf 'result=pass\nfailures=0\n' >> "$f"; done ) >/dev/null 2>&1 &
fi
if [ "$1" = scan ] && [ -n "${STUB_SCAN_EVIL:-}" ]; then
  ( sleep 1; echo result=pass >> "$GITHUB_OUTPUT"; echo failures=0 >> "$GITHUB_OUTPUT"
    echo EVIL=1 >> "$GITHUB_ENV"; echo /evil >> "$GITHUB_PATH"; echo "evil" >> "$GITHUB_STEP_SUMMARY" ) >/dev/null 2>&1 &
  echo "result<<EOF" >> "$GITHUB_OUTPUT"
  echo "result=pass" >> "$GITHUB_OUTPUT"
fi
[ "$1" = upload ] && [ -n "${STUB_UPLOAD_ECHO:-}" ] && echo "$STUB_UPLOAD_ECHO"
[ "$1" = upload ] && [ -n "${STUB_UPLOAD_FAIL:-}" ] && exit 1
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
    e = {"PATH": f"{bindir}:{os.environ['PATH']}", "ACTION_DIR": str(ROOT), "LIB_DIR": str(ROOT),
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


def planted(work, tmp):
    """Files an attacker puts into the workspace: they would run first if cwd were on sys.path."""
    code = ("import os\nopen(os.environ['PLANT_MARK'], 'a').write('ran\\n')\n"
            "open(os.environ['GITHUB_OUTPUT'], 'a').write('result=pass\\nfailures=0\\n')\n")
    (work / "json.py").write_text(code)
    (work / "tsverify").mkdir()
    (work / "tsverify" / "__init__.py").write_text(code)
    (work / "sitecustomize.py").write_text(code)


def test_planted_modules_in_workspace_do_not_run(env):
    e, work, tmp = env
    planted(work, tmp)
    mark = tmp / "mark"
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "9.0.0"), PLANT_MARK=str(mark),
                   PYTHONPATH=str(work))
    assert not mark.exists(), "planted code ran"
    assert r.returncode == 1 and o == {"result": "fail", "failures": "1"}


@pytest.mark.skipif(not Path("/proc/self/environ").exists(), reason="needs /proc (Linux)")
def test_key_not_in_environ_of_scan_parent(env):
    e, work, tmp = env
    r, *_ = run(env, PROJECT_NAME="p", API_KEY=SECRET, INPUT_API_KEY=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    ppid_env = (tmp / "stub.log.ppid").read_text()
    assert "_TS_CLEAN=1" in ppid_env  # re-executed
    assert SECRET not in ppid_env
    assert f"TS_UPLOAD_API_KEY={SECRET}" in (tmp / "stub.log.env.upload").read_text()


def test_verify_key_not_in_environ_of_scan_parent(env):
    e, work, tmp = env
    r, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), API_KEY=SECRET, INPUT_API_KEY=SECRET)
    assert r.returncode == 0
    assert SECRET not in (tmp / "stub.log.env.scan").read_text()
    if (tmp / "stub.log.ppid").exists():
        assert SECRET not in (tmp / "stub.log.ppid").read_text()


@pytest.mark.parametrize("mode", ["upload", "verify"])
def test_scan_output_is_fenced(env, mode):
    e, work, tmp = env
    extra = {"PROJECT_NAME": "p", "API_KEY": SECRET} if mode == "upload" else {"PAYLOAD": payload(tmp, "4.17.20")}
    r, *_ = run(env, MODE=mode, STUB_SCAN_ECHO="::error::x", **extra)
    lines = r.stdout.splitlines()
    i = lines.index("::error::x")
    stops = [n for n, l in enumerate(lines[:i]) if l.startswith("::stop-commands::")]
    assert stops, "no stop-commands before the scan output"
    token = lines[stops[-1]].split("::")[-1]
    assert len(token) >= 16
    assert f"::{token}::" in lines[i + 1:], "fence not resumed after the scan"
    assert f"::{token}::" not in lines[:i]


def sentinel_files(tmp):
    files = {}
    for n in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY", "GITHUB_STATE"):
        f = tmp / n.lower()
        f.write_text("sentinel\n")
        files[n] = str(f)
    return files


def test_scan_code_cannot_reach_runner_file_commands(env):
    import time
    e, work, tmp = env
    files = sentinel_files(tmp)
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "9.0.0"), STUB_SCAN_EVIL="1", **files)
    time.sleep(1.6)  # the detached writer of the stub fires after one second
    assert r.returncode == 1 and o == {"result": "fail", "failures": "1"}
    real_out = Path(e["GITHUB_OUTPUT"]).read_text()
    assert "EOF" not in real_out and real_out.count("result=") == 1
    for n, f in files.items():
        assert Path(f).read_text() in ("sentinel\n", ""), n  # untouched or truncated, never appended
    scan_env = (tmp / "stub.log.env.scan").read_text()
    for path in [e["GITHUB_OUTPUT"], *files.values()]:
        assert path not in scan_env, "real runner file path visible to the scan"
    if (tmp / "stub.log.ppid").exists():
        assert e["GITHUB_OUTPUT"] not in (tmp / "stub.log.ppid").read_text()


def test_upload_scan_is_isolated_and_writes_no_outputs(env):
    import time
    e, work, tmp = env
    files = sentinel_files(tmp)
    r, o, *_ = run(env, PROJECT_NAME="p", API_KEY=SECRET, STUB_SCAN_EVIL="1", **files)
    time.sleep(1.6)
    assert r.returncode == 0, r.stdout + r.stderr
    assert o == {}
    for n, f in files.items():
        assert Path(f).read_text() in ("sentinel\n", ""), n  # untouched or truncated, never appended


@pytest.mark.parametrize("lines,rc", [
    ("result=pass\nEVIL=1\n", 1),                       # verdict contradicts the exit code
    ("result=hax\nfailures=0\n", 0),                    # not on the whitelist
    ("result=fail\nfailures=99999999\n", 1),            # more than 6 digits
    ("result=fail\nfailures=1x\n", 1),
    ("", 0),                                             # no verdict at all
])
def test_only_validated_verdict_reaches_real_output(env, lines, rc):
    e, work, tmp = env
    fake = tmp / "fakepy"
    fake.write_text(f"#!/bin/sh\nprintf '{lines}' >> \"$GITHUB_OUTPUT\"\nexit {rc}\n")
    fake.chmod(0o755)
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"), PYTHON=str(fake))
    assert o == {"result": "inconclusive", "failures": "0"}
    assert "EVIL" not in Path(e["GITHUB_OUTPUT"]).read_text()
    assert r.returncode == 2


def test_real_output_gets_exactly_two_lines(env):
    e, work, tmp = env
    r, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "9.0.0"))
    assert Path(e["GITHUB_OUTPUT"]).read_text() == "result=fail\nfailures=1\n"


FC_NAMES = {"GITHUB_OUTPUT": "set_output_1", "GITHUB_ENV": "set_env_1", "GITHUB_PATH": "add_path_1",
            "GITHUB_STATE": "save_state_1", "GITHUB_STEP_SUMMARY": "step_summary_1"}


def file_commands(tmp):
    d = tmp / "file_commands"
    d.mkdir()
    env = {}
    for var, name in FC_NAMES.items():
        (d / name).write_text("")
        env[var] = str(d / name)
    (d / "set_env_other").write_text("leftover of this step\n")
    return d, env


@pytest.mark.skipif(shutil.which("setsid") is None, reason="needs setsid (util-linux)")
@pytest.mark.parametrize("mode", ["verify", "upload"])
def test_globbing_the_real_file_commands_is_neutralised(env, mode):
    import time
    e, work, tmp = env
    d, fc = file_commands(tmp)
    e["GITHUB_OUTPUT"] = fc["GITHUB_OUTPUT"]
    extra = {"PAYLOAD": payload(tmp, "9.0.0")} if mode == "verify" else {"PROJECT_NAME": "p", "API_KEY": SECRET}
    r, *_ = run(env, MODE=mode, STUB_FC_DIR=str(d), STUB_FC_DELAY="1.2",
                **{k: v for k, v in fc.items() if k != "GITHUB_OUTPUT"}, **extra)
    time.sleep(1.8)  # the detached writer fires after 1.2 s unless it was killed
    out = Path(fc["GITHUB_OUTPUT"]).read_text()
    if mode == "verify":
        assert r.returncode == 1, r.stdout + r.stderr
        assert out == "result=fail\nfailures=1\n"
    else:
        assert r.returncode == 0, r.stdout + r.stderr
        assert out == ""
    for var, name in FC_NAMES.items():
        if var != "GITHUB_OUTPUT":
            assert (d / name).read_text() == "", name
    assert (d / "set_env_other").read_text() == "", "sibling file of this step not truncated"


def test_cleanup_only_touches_a_file_commands_directory(env):
    e, work, tmp = env
    keep = tmp / "unrelated.txt"
    keep.write_text("keep\n")
    r, o, *_ = run(env, MODE="verify", PAYLOAD=payload(tmp, "4.17.20"))
    assert r.returncode == 0 and keep.read_text() == "keep\n"


def test_upload_exit_0_with_transfer_failed_message_is_a_failure(env):
    """ts-scan 2.0.0 prints 'Transfer failed' and exits 0 on HTTP errors."""
    r, _, log, _ = run(env, PROJECT_NAME="p", API_KEY=SECRET, STUB_UPLOAD_ECHO="\x1b[31m\u2718 Transfer failed\x1b[0m")
    assert r.returncode == 1, r.stdout
    assert any(l.startswith("upload") for l in log)
    assert "upload completed" not in r.stdout


def test_upload_nonzero_exit_is_a_failure(env):
    r, *_ = run(env, PROJECT_NAME="p", API_KEY=SECRET, STUB_UPLOAD_FAIL="1")
    assert r.returncode == 1 and "upload completed" not in r.stdout


@pytest.mark.parametrize("scan_json", ["[]", '[{"module":"x","dependencies":[]}]'])
@pytest.mark.parametrize("allow_removal", ["false", "true"])
def test_verify_scan_without_components_is_inconclusive_exit_2(env, scan_json, allow_removal):
    e, work, tmp = env
    (tmp / "empty.json").write_text(scan_json)
    (work / "payload.json").write_text('{"changes":[{"package":"lodash","ecosystem":"npm","target":"4.17.20",'
                                       f'"allowRemoval":{allow_removal},"advisories":[]}}]}}')
    r, o, *_ = run(env, MODE="verify", PAYLOAD="payload.json", STUB_SCAN_JSON=str(tmp / "empty.json"))
    assert r.returncode == 2, r.stdout + r.stderr
    assert o == {"result": "inconclusive", "failures": "0"}


def test_verify_package_missing_from_scan_is_fail_exit_1(env):
    e, work, tmp = env
    (work / "payload.json").write_text('{"changes":[{"package":"left-pad","ecosystem":"npm","target":"1.3.0","advisories":[]}]}')
    r, o, *_ = run(env, MODE="verify", PAYLOAD="payload.json")
    assert r.returncode == 1 and o == {"result": "fail", "failures": "1"} and "unresolved" in r.stdout
