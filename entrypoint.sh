#!/bin/bash
# TrustSource ts-scan action entrypoint.
#   MODE=upload (default): scan the workspace and upload the result to TrustSource.
#   MODE=verify:           scan the workspace, upload nothing, check the result against a payload.
# The API key is only ever handed to ts-scan through the environment (TS_UPLOAD_API_KEY),
# never as a command line argument, and never printed.
set -euo pipefail

ACTION_DIR="${ACTION_DIR:-/}"
SCAN_FILE="${SCAN_FILE:-/tmp/scan.json}"
VERSION="$(tr -d '[:space:]' < "$ACTION_DIR/VERSION")"
MODE="${MODE:-upload}"

mask() { # first five characters, then ***
    local s="$1"
    if [ "${#s}" -le 5 ]; then printf '***'; else printf '%s***' "${s:0:5}"; fi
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
    if [ -z "${API_KEY:-}" ]; then
        echo "Error: api_key is required in upload mode"
        exit 1
    fi
    echo "...project: $(mask "$PROJECT_NAME")"
    # The scan runs npm/mvn/gradle on untrusted workspace code, so the key must not be in its
    # environment. Keep it in an unexported shell variable, drop it from the environment, and
    # hand it to the one command that needs it (ts-scan upload reads TS_UPLOAD_API_KEY itself).
    # The key is never echoed; GitHub masks secret inputs in the log by itself.
    upload_key="$API_KEY"
    unset API_KEY INPUT_API_KEY TS_UPLOAD_API_KEY

    scan_args=()
    TAG="${TAG:-${GITHUB_SHA:-}}"
    BRANCH="${BRANCH:-${GITHUB_REF_NAME:-}}"
    [ -n "$TAG" ] && scan_args+=(--tag "$TAG")
    [ -n "$BRANCH" ] && scan_args+=(--branch "$BRANCH")

    echo "...scanning workspace..."
    ts-scan scan ${scan_args[@]+"${scan_args[@]}"} -o "$SCAN_FILE" "$(pwd)"

    if [ -f "$SCAN_FILE" ]; then
        echo "...uploading scan result to TrustSource..."
        TS_UPLOAD_API_KEY="$upload_key" ts-scan upload --project-name "$PROJECT_NAME" "$SCAN_FILE"
    else
        echo "Error: scan produced no result file"
        exit 1
    fi
    unset upload_key
    echo "...end (upload completed)"
    ;;

verify)
    # No API key is needed or read in this mode.
    unset API_KEY INPUT_API_KEY TS_UPLOAD_API_KEY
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
    if ! ts-scan scan -o "$SCAN_FILE" "$(pwd)"; then
        inconclusive "ts-scan failed"
    fi
    [ -f "$SCAN_FILE" ] || inconclusive "scan produced no result file"

    echo "...checking resolved components against the payload..."
    rc=0
    PYTHONPATH="$ACTION_DIR${PYTHONPATH:+:$PYTHONPATH}" "${PYTHON:-python3}" -m tsverify \
        --payload "$PAYLOAD" --scan "$SCAN_FILE" --workspace "${GITHUB_WORKSPACE:-$(pwd)}" || rc=$?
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
