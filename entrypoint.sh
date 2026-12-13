#!/bin/bash
# TrustSource ts-scan action entrypoint.
#   MODE=upload (default): scan the workspace and upload the result to TrustSource.
#   MODE=verify:           scan the workspace, upload nothing, check the result against a payload.
# The API key is only ever handed to ts-scan through the environment (TS_UPLOAD_API_KEY),
# never as a command line argument, and never printed.
set -euo pipefail

# Re-exec once so the API key is never in the environment of this long-lived process: `unset` does not
# change the initial environ that /proc/<pid>/environ shows, and the scanners (npm, mvn, ...) run
# untrusted workspace code as root. The key travels to the clean process through fd 3 only.
if [ -z "${_TS_CLEAN:-}" ]; then
    exec env -u API_KEY -u INPUT_API_KEY -u TS_UPLOAD_API_KEY _TS_CLEAN=1 "$BASH" "$0" "$@" 3<<<"${API_KEY:-${INPUT_API_KEY:-}}"
fi
upload_key=""
read -r upload_key <&3 || true
exec 3<&-

ACTION_DIR="${ACTION_DIR:-/}"
LIB_DIR="${LIB_DIR:-/opt/ts-scan-action}"  # contains the tsverify package
SCAN_FILE="${SCAN_FILE:-/tmp/scan.json}"
VERSION="$(tr -d '[:space:]' < "$ACTION_DIR/VERSION")"
MODE="${MODE:-upload}"

mask() { # first five characters, then ***
    local s="$1"
    if [ "${#s}" -le 5 ]; then printf '***'; else printf '%s***' "${s:0:5}"; fi
}

# Run a command whose output is not trusted (scanners run workspace code): between the stop-commands
# line and its random resume token the runner does not interpret ::error::, ::add-mask:: and friends.
fenced() {
    local token rc=0
    token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    echo "::stop-commands::$token"
    "$@" || rc=$?
    echo "::$token::"
    return "$rc"
}

set_output() { # name value
    if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >> "$GITHUB_OUTPUT"; fi
}

echo "Triggered action by: GitHub Actions, Starting at ver $VERSION"
echo "...mode: $MODE"
echo "...working directory: $(pwd)"

rm -f "$SCAN_FILE"

case "$MODE" in
upload)
    echo "...validating inputs..."
    if [ -z "${PROJECT_NAME:-}" ]; then
        echo "Error: project_name is required in upload mode"
        exit 1
    fi
    if [ -z "$upload_key" ]; then
        echo "Error: api_key is required in upload mode"
        exit 1
    fi
    echo "...project: $(mask "$PROJECT_NAME")"
    scan_args=()
    TAG="${TAG:-${GITHUB_SHA:-}}"
    BRANCH="${BRANCH:-${GITHUB_REF_NAME:-}}"
    [ -n "$TAG" ] && scan_args+=(--tag "$TAG")
    [ -n "$BRANCH" ] && scan_args+=(--branch "$BRANCH")

    echo "...scanning workspace..."
    fenced ts-scan scan ${scan_args[@]+"${scan_args[@]}"} -o "$SCAN_FILE" "$(pwd)"

    if [ -f "$SCAN_FILE" ]; then
        echo "...uploading scan result to TrustSource..."
        TS_UPLOAD_API_KEY="$upload_key" fenced ts-scan upload --project-name "$PROJECT_NAME" "$SCAN_FILE"
    else
        echo "Error: scan produced no result file"
        exit 1
    fi
    unset upload_key
    echo "...end (upload completed)"
    ;;

verify)
    # No API key is needed or read in this mode (it was dropped by the re-exec above).
    upload_key=""
    inconclusive() {
        echo "...inconclusive: $1"
        set_output result inconclusive
        set_output failures 0
        exit 2
    }
    echo "...validating inputs..."
    [ -n "${PAYLOAD:-}" ] || inconclusive "input payload is required in verify mode"
    [ -f "$PAYLOAD" ] || inconclusive "payload file not found: $PAYLOAD"

    echo "...scanning workspace..."
    if ! fenced ts-scan scan -o "$SCAN_FILE" "$(pwd)"; then
        inconclusive "ts-scan failed"
    fi
    [ -f "$SCAN_FILE" ] || inconclusive "scan produced no result file"

    echo "...checking resolved components against the payload..."
    rc=0
    # Isolated mode (-I): neither the current directory (the untrusted workspace) nor PYTHON* variables
    # reach sys.path, so planted json.py or tsverify/ files cannot run.
    env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP "${PYTHON:-python3}" -I -c \
        'import sys; sys.path.insert(0, sys.argv[1]); from tsverify.__main__ import main; sys.exit(main(sys.argv[2:]))' \
        "$LIB_DIR" --payload "$PAYLOAD" --scan "$SCAN_FILE" --workspace "${GITHUB_WORKSPACE:-$(pwd)}" || rc=$?
    case "$rc" in
        0) echo "...end (pass)" ;;
        1) echo "...end (fail)" ;;
        2) echo "...end (inconclusive)" ;;
        *) # the checker died without a verdict: never a pass, never a plain fail
           set_output result inconclusive
           set_output failures 0
           echo "...end (inconclusive: checker exited with $rc)"
           rc=2 ;;
    esac
    exit "$rc"
    ;;

*)
    echo "Error: unknown mode '$MODE' (use upload or verify)"
    exit 1
    ;;
esac
