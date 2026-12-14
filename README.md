![Logo](assets/logo.png)

# TrustSource ts-scan action

A GitHub Action that scans your repository for dependencies and security vulnerabilities using the TrustSource [ts-scan](https://github.com/TrustSource/ts-scan) tool.

Version: see [`VERSION`](VERSION) and [`CHANGELOG.md`](CHANGELOG.md). The version is printed in the first line of every run.

## Features

- Scans multiple dependency management systems (npm, Maven, Python, ...)
- `upload` mode (default): scan and upload the result to TrustSource
- `verify` mode: scan and check the result against a payload of fixes, no upload and no secret
- Runs in a slim Docker container (about 0.67 GB; v1 was 3.19 GB)

## Upgrading from v1 (breaking changes in v2)

v2 is a major release. The image no longer contains Gradle, .NET, Mono, Scancode, SCANOSS or ts-deepscan, and ts-scan is installed without its optional extra `analyse`. Compared with v1 this means:

- **Gradle, .NET (NuGet) and Mono projects are no longer scanned** (the tools are not in the image).
- **The `analyse` features of ts-scan are gone**: license text analysis (Scancode / ts-deepscan), SCANOSS snippet matching and the deepscans they produce. `ts-scan scan` prints the hint `Skipped generic file analysis because ts-deepscan is not installed. Install it with: pip install "ts-scan[analyse]"` and carries on. **That advice does not apply in this image**: the action image is fixed, installing the extra at run time is not possible, and it would not be supported. Stay on `@v1` if you need the analysis.
- **Syft is not in the image**, so `ts-scan scan --use-syft` is not available in v2.
- Supported: npm, pip (PyPI) and Maven.

If you need any of these, **stay on `@v1`**.

Why the ts-scan version is a commit pin: ts-scan 2.0.0 is a major upgrade that is deliberately not yet released to Docker Hub `latest` or PyPI, so the pipelines of v1 users are not broken. The `Dockerfile` therefore installs the exact 2.0.0 commit. **Replace the pin by the release once ts-scan 2.0.0 is released.**

## Inputs

| Input | Mode | Description | Required | Default |
|-------|------|-------------|----------|---------|
| `mode` | both | `upload` or `verify` | No | `upload` |
| `project_name` | upload | Name of the project in TrustSource | In upload mode | |
| `api_key` | upload | TrustSource API key | In upload mode | |
| `tag` | upload | VCS tag or commit SHA stored with the scan | No | `${{ github.sha }}` |
| `branch` | upload | VCS branch stored with the scan | No | `${{ github.ref_name }}` |
| `payload` | verify | Path (relative to the workspace) of the payload JSON | In verify mode | |

Outputs (verify mode): `result` (`pass`, `fail`, `inconclusive`) and `failures` (number of failing checks).

## Usage

### Upload (unchanged from v1)

```yaml
name: Dependency Scan
on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  dependency-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Run TrustSource Scan
        uses: TrustSource/ts-scan-action@v2
        with:
          project_name: 'my-awesome-project'
          api_key: ${{ secrets.TRUSTSOURCE_API_KEY }}
```

The scan carries the commit SHA and branch (`ts-scan scan --tag --branch`), so a later analysis can be tied to a commit.

### Verify

```yaml
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: verify
        uses: TrustSource/ts-scan-action@v2
        with:
          mode: verify
          payload: .autofix/payload.json
      - run: echo "result=${{ steps.verify.outputs.result }} failures=${{ steps.verify.outputs.failures }}"
        if: always()
```

Verify mode scans the workspace and checks, for every entry of `changes[]` in the payload:

- every resolved version of the package is `>= target` and, if `targetMax` is set, `<= targetMax` (null: no upper bound);
- no advisory `affected` range matches any resolved version (comma = AND, list = OR);
- a package missing from the resolved tree is `unresolved` and fails (exit 1), unless the change sets `"allowRemoval": true`. Why: the package the fix changed must still be present in the scan; if it is gone, the fix is not verified (a removal is only accepted when the payload says so);
- a scan that finds no components at all (for example an empty project directory with only the payload file) is `inconclusive` (exit 2), never a pass, also with `allowRemoval`.

Payload fields used: `changes[].package`, `ecosystem` (`npm`, `pypi`/`pip`, `maven`), optional `purl`, `target`, `targetMax`, `allowRemoval`, `advisories[].id`, `advisories[].affected`.

Exit code 0: all pass. 1: at least one change fails, each is listed with package, resolved versions and violated rule (`below-target`, `above-target-max`, `still-affected`, `unresolved`, `unparsable-version`, `unparsable-range`). 2 (`inconclusive`): scan unavailable or unparsable, payload unreadable. Inconclusive is never a pass.

Limits:
- Version order: npm uses SemVer, pypi PEP 440 (`packaging`), maven a numeric comparator that is not the full Maven `ComparableVersion` (unknown qualifiers rank low; `1.0-1` is read as `1.0.1`).
- ts-scan 2.0.0 resolves Python packages from the environment it runs in (importlib metadata), not from lock files. In the action container that is the container, so a Python package from the workspace can be `unresolved` or show the container's version. Treat pypi verification as limited until ts-scan reads lock files.

Assumptions pending ts-autofix #13 (payload contract): the `allowRemoval` field, the `ecosystem` spellings (`npm`, `pypi`/`pip`, `maven`), `changes` at the top level and the Maven package name as `group:artifact` or purl may change.

## Known limitations

- ts-scan 2.0.0 resolves Python packages from the environment it runs in, not from lock files (upstream ts-scan issue). Verify on pypi can report `unresolved` or the container's version.
- `ts-scan upload` 2.0.0 may exit 0 on some transfer failures (e.g. HTTP errors; it prints "Transfer failed"); a refused connection gives exit 1. The action fails (exit 1) in both cases: it checks the exit code and the "Transfer failed" line in the upload output (upstream ts-scan issue; v1 did not detect the first case).
- npm lifecycle scripts of the scanned project do not run: ts-scan runs `npm install --ignore-scripts --omit=dev` unless `--node:enableLifecycleScripts` is given, which the action never does (tested with a fixture in `tests/test_slim_image.py`, including a positive control).
- Maven: ts-scan runs `mvn dependency:tree`, `dependency:sources` and `help:*` on your `pom.xml`. Maven then loads and runs code that your repository controls: build extensions (`<extensions>`, `.mvn/extensions.xml`), plugin dependencies, JVM options in `.mvn/jvm.config` and `.mvn/maven.config`, and artifacts from the repositories your pom declares. This runs as root in the action container with your workspace and your checkout credentials. Neither Maven nor ts-scan offers an option to prevent it (`-o` does not). It is the same trust you give your own `mvn` build. Only scan code you trust. In verify mode, do not run the action on pull requests from untrusted forks or authors. A separate unprivileged scan container is planned as a follow-up.
- The npm scan runs a real `npm install` in your workspace: it creates `node_modules` and may write `package-lock.json`.
- Scanners run workspace code as root in the container (not npm lifecycle scripts, see above). The API key is kept out of their environment (re-exec, fd 3); their output is fenced against workflow commands; the verify checker runs isolated (`python -I`). 
- Full isolation of untrusted scan code needs a separate unprivileged scan container (see Security notes, docker.sock); a negative control for the `runner-isolation` CI job (showing it fails without the cleanup) is a follow-up.
- The image is multi-arch capable (amd64 and arm64; the base `python:3.12-slim` is pinned by a multi-arch index digest). GitHub-hosted runners build the amd64 image.
- Gradle, .NET and Mono projects are not scanned (removed in v2, see "Upgrading from v1").

## Security notes

- The API key is passed to ts-scan **only through the environment** (`TS_UPLOAD_API_KEY`, the variable ts-scan reads itself). It is never a command line argument (those show up in process listings) and is never printed. Store it as a GitHub secret.
- Verify mode needs **no secrets**: do not pass `api_key` to it.
- **What the action neutralises.** The scan (package managers, ts-scan) runs workspace code. The runner bind-mounts its real file-command files (`GITHUB_OUTPUT`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STATE`, `GITHUB_STEP_SUMMARY`, under `/github/file_commands`) into the container, and code running as root can find them by globbing. The action therefore (1) gives the scan only private stand-in files and keeps the real paths out of its environment, (2) runs the scan in its own session and kills its process group afterwards, and, as PID 1 of the container, every other process, (3) truncates all real file-command files of the step, and only then (4) writes exactly two validated lines (`result`, `failures`) to the real output. Upload mode does the same cleanup and writes no outputs. A CI job (`runner-isolation`) proves this on a real runner with a scanner that attacks the real files. Trust the verify `result` together with the step outcome and exit code: 0 pass, 1 fail, 2 inconclusive.
- **Residual risk: docker.sock.** The runner mounts `/var/run/docker.sock` into Docker actions. Scan code running as root can start a sibling container in another PID namespace, which can write the real runner files after the cleanup or leave state on the host. The cleanup (`setsid`, `kill -9 -1`, truncation) therefore defends against code that stays inside the container only. The verify `result` is trustworthy only for workspaces whose build tooling you trust (the repository's own code), and must always be read together with the step outcome and exit code. Full isolation would need a separate unprivileged scan container (possible future work).
- **Residual risk.** Scan code runs as root with the privileges of the repository's own build tooling; the container is not a sandbox against it (it can read the workspace and, in upload mode, is not given the API key but runs in the same container as the later upload). The uid was deliberately not changed, because the runner-owned workspace files must stay readable and writable for existing users.
- `project_name` and `api_key` are `required: false` in `action.yml` because verify mode needs neither; upload mode checks them at runtime and fails with exit 1 if missing.
- Third-party actions in this repository's CI are pinned by commit SHA.

## Updating the pins

The image has these pins in the `Dockerfile`:

- **Base image** `python:3.12-slim@sha256:...` (multi-arch index digest, amd64 and arm64). Get a newer digest with `docker buildx imagetools inspect python:3.12-slim`, replace the digest, rebuild. Dependabot (docker) proposes digest updates. Node/npm, Maven and a headless JRE come from the Debian packages of that base.
- **ts-scan** `TS_SCAN_VERSION` and `TS_SCAN_REF`: ts-scan 2.0.0 is a major upgrade that is not yet released to Docker Hub `latest` or PyPI on purpose (v1 pipelines must not break), so it is installed from the exact commit, **without** `[analyse]`. The build fails if `ts-scan --version` differs from `TS_SCAN_VERSION`. Once 2.0.0 is released, replace the commit pin by `pip install ts-scan==<version>` (still without `[analyse]`).

## Notes

- There is no `module` input and none is planned: TrustSource assigns the module via the root component of the scan.
- The container runs as root on purpose, because the workspace files are owned by the runner user and the scanners must read (and, for package managers, write) them.
- Verify mode checks that the payload file lies inside the workspace; an empty scan, an empty or missing `changes` list, or an unreadable or oversized (more than 10 MB) payload or scan result is `inconclusive`, never a pass.
- The API key is not part of the environment of the scan (which runs package managers on workspace code); it is handed only to `ts-scan upload`.

## Setup

1. Get your TrustSource API key (Administration / Scanners & API Keys).
2. Add it as repository secret `TRUSTSOURCE_API_KEY` (Settings, Secrets and variables, Actions).
3. Create a workflow from the usage example above.

## Development

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q && shellcheck entrypoint.sh
# opt-in tests inside the image (build it first with the tag below; /proc/1/environ, slim-image content, real scans): RUN_DOCKER_TESTS=1 pytest tests/test_docker.py tests/test_slim_image.py
docker build -t ts-scan-action-test .
```

`tests/fixtures/scan-npm.json` and `scan-pypi.json` are real `ts-scan scan -o` output (ts-scan 2.0.0, paths replaced); `scan-maven-synthetic.json` is written by hand in the same structure. `tests/fixtures/projects/{npm,pypi,maven}` are the workspaces of the real-scan tests (`tests/test_slim_image.py`, the Maven one needs network access).

## License

This project is licensed under the terms specified in the LICENSE file.

## Support

- **GitHub Action**: create an issue in this repository
- **TrustSource platform**: contact TrustSource support
- **ts-scan**: see the [TrustSource documentation](https://trustsource.github.io/ts-scan/)
