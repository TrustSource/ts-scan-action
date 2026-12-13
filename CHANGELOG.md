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
- ts-scan is pinned to 2.0.0 (exact commit, build arg `TS_SCAN_REF`) instead of `trustsource/ts-scan:latest`;
  the image is now based on `python:3.12-slim` with npm and Maven. Gradle, .NET and Mono are no longer
  in the image.
- The project name is logged masked.

### Security
- The API key reaches ts-scan only through the environment (`TS_UPLOAD_API_KEY`), never as the
  `--api-key` command line argument, and is never printed.
- Verify mode runs without any secret.
