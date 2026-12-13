"""Opt-in tests of the slim image (RUN_DOCKER_TESTS=1, image tag in DOCKER_IMAGE, default
ts-scan-action-test): the heavy tools of v1 are gone, the ones the action needs are there, and a real
ts-scan scan works for npm, pypi and maven fixtures in verify mode (the Maven scan needs network access)."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

IMAGE = os.environ.get("DOCKER_IMAGE", "ts-scan-action-test")
PROJECTS = Path(__file__).parent / "fixtures" / "projects"

pytestmark = pytest.mark.skipif(os.environ.get("RUN_DOCKER_TESTS") != "1", reason="set RUN_DOCKER_TESTS=1")


def sh(script):
    return subprocess.run(["docker", "run", "--rm", "--entrypoint", "sh", IMAGE, "-c", script],
                          capture_output=True, text=True)


def test_removed_tools_are_not_installed():
    r = sh("pip list --format=freeze")
    assert r.returncode == 0, r.stderr
    names = {line.split("==")[0].lower().replace("_", "-") for line in r.stdout.splitlines()}
    assert "ts-scan" in names
    for banned in ("scancode-toolkit", "scanoss", "ts-deepscan", "pyminr"):
        assert banned not in names, banned
    assert not [n for n in names if n.startswith(("scancode", "scanoss", "ts-deepscan"))]


def test_removed_package_managers_are_absent_and_needed_ones_present():
    r = sh("for t in gradle dotnet mono; do command -v $t && echo PRESENT-$t; done; exit 0")
    assert r.stdout.strip() == "", r.stdout
    r = sh("set -e; syft --version; mvn -v; node -v; npm -v; ts-scan --version")
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("eco,package,target,expected_rc", [
    ("npm", "lodash", "4.17.20", 0),
    ("npm", "lodash", "4.17.21", 1),
    ("pypi", "requests", "2.32.5", 0),  # ts-scan 2.0.0 resolves pypi packages from the image environment
    ("maven", "org.apache.commons:commons-lang3", "3.12.0", 0),
    ("maven", "org.apache.commons:commons-lang3", "3.14.0", 1),
])
def test_real_verify_scan(tmp_path, eco, package, target, expected_rc):
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / eco, ws)
    (ws / "payload.json").write_text(
        '{"changes":[{"package":"%s","ecosystem":"%s","target":"%s","advisories":[]}]}' % (package, eco, target))
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ws}:/github/workspace", "-w", "/github/workspace",
                        "-e", "MODE=verify", "-e", "PAYLOAD=payload.json", "-e", "GITHUB_WORKSPACE=/github/workspace",
                        IMAGE], capture_output=True, text=True)
    assert r.returncode == expected_rc, r.stdout + r.stderr
    assert "result=" + ("pass" if expected_rc == 0 else "fail") in r.stdout


def test_real_upload_scan_reaches_the_upload_step(tmp_path):
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / "maven", ws)
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ws}:/github/workspace", "-w", "/github/workspace",
                        "-e", "PROJECT_NAME=fixture", "-e", "API_KEY=dummy-key-0123", "-e", "TAG=abc", "-e", "BRANCH=main",
                        IMAGE], capture_output=True, text=True)
    out = r.stdout + r.stderr
    assert "Maven scan is done" in out and "Uploading dependencies scan" in out, out
    assert "dummy-key-0123" not in out
