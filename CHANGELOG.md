# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/),
versioning: [Semantic Versioning](https://semver.org/). The current version is in the file `VERSION`
and is printed in the first line of every run log.

## [2.0.0] - Unreleased

### Added
- `mode: verify | upload` (default `upload`). Verify mode scans the workspace, uploads nothing and needs
  no API key; it checks the resolved components against the `payload` file (target, targetMax,
  affected ranges) and sets the outputs `result` (pass, fail, inconclusive) and `failures`.
  Exit codes: 0 pass, 1 fail, 2 inconclusive.
- Inputs `tag` and `branch` (defaults: commit SHA and ref name), passed to `ts-scan scan --tag --branch`
  so an upload is tied to a commit.
- First log line `Triggered action by: GitHub Actions, Starting at ver <VERSION>`; every step is announced.
- Unit tests (pytest), shellcheck and CI; dependabot for GitHub Actions and Docker.

### Changed
- `project_name` and `api_key` are required only in upload mode (checked in the entrypoint).
- ts-scan is pinned to 2.0.0 (exact commit, build arg `TS_SCAN_REF`) instead of `trustsource/ts-scan:latest`.
  The image is based on the former `latest` image, pinned by digest, so all package managers stay available
  (Maven, npm, Gradle, .NET, Mono); ts-scan 2.0.0 is installed on top.
- The project name is logged masked.
- There is no `module` input: TrustSource assigns the module via the root component of the scan.

### Known limitations
- Upstream ts-scan 2.0.0: Python packages are resolved from the scanner's own environment, so verify on pypi
  is limited; `ts-scan upload` exits 0 when the transfer fails.
- Scanners (npm, Maven, ts-scan itself) execute workspace code as root in the container; the runner's
  file-command paths are not exposed to them (see Security), but the container is not a sandbox.
- docker.sock: the runner mounts it into Docker actions, so scan code running as root can start a sibling
  container (own PID namespace) that writes the real runner files after the cleanup or leaves state on the
  host. The cleanup defends against code inside the container only; the verify `result` is trustworthy only
  for workspaces whose build tooling you trust, and must be read together with the step outcome and exit
  code. A separate unprivileged scan container would be needed for full isolation (future work).
- Follow-ups: a negative control for the `runner-isolation` CI job; hash-pinned/constrained installation of the ts-scan commit (`--require-hashes`, constraints
  file) and a dependabot entry for pip are not part of 2.0.0.
- Payload fields `allowRemoval` and the `ecosystem` spellings are assumptions pending ts-autofix #13.

### Security
- The API key reaches ts-scan only through the environment (`TS_UPLOAD_API_KEY`), never as the
  `--api-key` command line argument, and is never printed.
- Verify mode runs without any secret.
- The key is kept out of the environment of the scan, which runs package managers on workspace code.
- Verify output: untrusted values (package names, ids, versions) are sanitised and fenced with
  `::stop-commands::`; payload and scan result are capped at 10 MB, versions and range clauses at 128
  characters; the payload must lie inside the workspace.
- The entrypoint re-executes itself so the API key is not in the environment (`/proc/<pid>/environ`) of the
  process that runs the scanners; the key reaches only `ts-scan upload`, through a file descriptor.
- The checker runs in Python isolated mode (`-I`) from `/opt/ts-scan-action`: planted `json.py`, `tsverify/`
  or `PYTHONPATH` in the workspace cannot run in it.
- Scanner output is fenced with a random `::stop-commands::` token so workspace code cannot emit workflow commands.
- Scan code runs with private stand-ins for `GITHUB_OUTPUT`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STATE` and
  `GITHUB_STEP_SUMMARY`; the real output file gets exactly two validated lines (`result` from a whitelist that
  must match the checker's exit code, `failures` as up to 6 digits) as the last action of the entrypoint.
- The runner bind-mounts its real file-command files into the container, where scan code running as root could
  glob them. The scan now runs in its own session whose process group is killed afterwards (as PID 1 also every
  other process), and all real file-command files of the step are truncated before the validated verdict is
  written (after waiting up to 5 s until no other process is alive); upload mode is cleaned up the same way. CI job `runner-isolation` proves it on a real runner.
- An empty scan, empty `changes`, or any checker crash is `inconclusive`, never a pass.
