"""Opt-in tests of the slim image (RUN_DOCKER_TESTS=1, image tag in DOCKER_IMAGE, default
ts-scan-action-test): the heavy tools of v1 are gone, the ones the action needs are there, and a real
ts-scan scan works for npm, pypi and maven fixtures in verify mode (the Maven scan needs network access)."""
import http.server
import os
import shutil
import subprocess
import threading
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
    r = sh("set -e; mvn -v; node -v; npm -v; ts-scan --version")
    assert r.returncode == 0, r.stdout + r.stderr


def test_syft_is_not_in_the_image():
    r = sh("command -v syft curl; exit 0")
    assert r.stdout.strip() == "", r.stdout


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


def run_action(ws, extra_env, *docker_args):
    return subprocess.run(["docker", "run", "--rm", *docker_args, "-v", f"{ws}:/github/workspace",
                           "-w", "/github/workspace", "-e", "GITHUB_WORKSPACE=/github/workspace",
                           *[a for k, v in extra_env.items() for a in ("-e", f"{k}={v}")], IMAGE],
                          capture_output=True, text=True)


VERIFY = {"MODE": "verify", "PAYLOAD": "payload.json"}


def test_empty_project_is_inconclusive_never_pass(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "payload.json").write_text(
        '{"changes":[{"package":"lodash","ecosystem":"npm","target":"4.17.20","allowRemoval":true,"advisories":[]}]}')
    r = run_action(ws, VERIFY)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "result=pass" not in r.stdout and "inconclusive" in r.stdout


def test_package_missing_from_a_real_scan_is_fail(tmp_path):
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / "npm", ws)
    (ws / "payload.json").write_text(
        '{"changes":[{"package":"left-pad","ecosystem":"npm","target":"1.3.0","advisories":[]}]}')
    r = run_action(ws, VERIFY)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "unresolved" in r.stdout


def test_npm_lifecycle_scripts_of_the_scanned_project_do_not_run(tmp_path):
    """ts-scan adds `npm install --ignore-scripts` unless --node:enableLifecycleScripts is given; the
    action never gives it. The fixture's root and dependency scripts would write MARKER-* files."""
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / "npm-scripts", ws)
    (ws / "payload.json").write_text(
        '{"changes":[{"package":"fx-dep","ecosystem":"npm","target":"1.0.0","advisories":[]}]}')
    r = run_action(ws, VERIFY)
    assert r.returncode in (0, 1), r.stdout + r.stderr
    assert (ws / "package-lock.json").exists(), "npm install did not run: " + r.stdout  # the scan really ran npm
    assert sorted(p.name for p in ws.glob("MARKER-*")) == []


def test_marker_fixture_is_valid_scripts_do_run_when_enabled(tmp_path):
    """Positive control: without it the test above could pass because the fixture is broken."""
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / "npm-scripts", ws)
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ws}:/w", "-w", "/w", "--entrypoint", "ts-scan", IMAGE,
                        "scan", "--node:enableLifecycleScripts", "-o", "/tmp/s.json", "/w"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in ws.glob("MARKER-*")) == [
        "MARKER-dep-postinstall", "MARKER-root-install", "MARKER-root-postinstall",
        "MARKER-root-preinstall", "MARKER-root-prepare"]


class _Stub(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        self.send_response(500)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"message":"boom"}')

    def log_message(self, *args):
        pass


@pytest.fixture
def http_500_server():
    srv = http.server.HTTPServer(("0.0.0.0", 0), _Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


UPLOAD = {"PROJECT_NAME": "fixture", "API_KEY": "dummy-key-0123"}


def test_upload_http_error_is_a_failure(tmp_path, http_500_server):
    """ts-scan upload prints 'Transfer failed' and exits 0 on an HTTP error; the action must still fail."""
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / "npm", ws)
    r = run_action(ws, {**UPLOAD, "TS_UPLOAD_BASE_URL": f"http://host.docker.internal:{http_500_server}"},
                   "--add-host", "host.docker.internal:host-gateway")
    out = r.stdout + r.stderr
    assert "Transfer failed" in out, out
    assert r.returncode == 1, out
    assert "upload completed" not in out


def test_upload_refused_connection_is_a_failure(tmp_path):
    """ts-scan upload exits 1 itself when the connection is refused."""
    ws = tmp_path / "ws"
    shutil.copytree(PROJECTS / "npm", ws)
    r = run_action(ws, {**UPLOAD, "TS_UPLOAD_BASE_URL": "http://127.0.0.1:9"})
    assert r.returncode == 1, r.stdout + r.stderr
    assert "upload completed" not in r.stdout
