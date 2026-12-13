#!/bin/bash
# TrustSource ts-scan action entrypoint.
#   MODE=upload (default): scan the workspace and upload the result to TrustSource.
#   MODE=verify:           scan the workspace, upload nothing, check the result against a payload.
# The API key is only ever handed to ts-scan through the environment (TS_UPLOAD_API_KEY),
# never as a command line argument, and never printed.
set -euo pipefail

# Re-exec once so the API key is never in the environment of this long-lived process: `unset` does not
# change the initial environ that /proc/<pid>/environ shows, and the scanners (npm, mvn, ...) run
# untrusted workspace code as root. The key and the real path of $GITHUB_OUTPUT travel to the clean
# process through fd 3 only; the runner's file-command variables are dropped from its environment.
if [ -z "${_TS_CLEAN:-}" ]; then
    exec env -u API_KEY -u INPUT_API_KEY -u TS_UPLOAD_API_KEY \
        -u GITHUB_OUTPUT -u GITHUB_ENV -u GITHUB_PATH -u GITHUB_STATE -u GITHUB_STEP_SUMMARY \
        _TS_CLEAN=1 "$BASH" "$0" "$@" \
        3<<<"${API_KEY:-${INPUT_API_KEY:-}}"$'\n'"${GITHUB_OUTPUT:-}"$'\n'"${GITHUB_ENV:-}"$'\n'"${GITHUB_PATH:-}"$'\n'"${GITHUB_STATE:-}"$'\n'"${GITHUB_STEP_SUMMARY:-}"
fi
# The real paths stay in unexported variables: never in the environment of the scan.
upload_key="" real_output="" real_env="" real_path="" real_state="" real_summary=""
read -r upload_key <&3 || true
read -r real_output <&3 || true
read -r real_env <&3 || true
read -r real_path <&3 || true
read -r real_state <&3 || true
read -r real_summary <&3 || true
exec 3<&-

# Scan code (npm, mvn, ts-scan itself) runs with private stand-ins for the runner's file commands, so
# it cannot write step outputs, environment, PATH or summaries, not even from a detached process later.
private_dir="$(umask 077 && mktemp -d)"
for v in OUTPUT ENV PATH STATE STEP_SUMMARY; do
    : > "$private_dir/$v"
    export "GITHUB_$v=$private_dir/$v"
done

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
# The command runs in its own session; afterwards its whole process group is killed, so nothing it
# started keeps running.
fenced() {
    local token rc=0 pid
    token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    echo "::stop-commands::$token"
    if command -v setsid >/dev/null 2>&1; then setsid "$@" & else "$@" & fi
    pid=$!
    wait "$pid" || rc=$?
    kill -9 -- "-$pid" 2>/dev/null || true
    echo "::$token::"
    return "$rc"
}

# The runner bind-mounts its real file-command files (/github/file_commands) into the container, where
# scan code running as root can find them by globbing. Cleaning up afterwards is the defence:
# 1. kill everything the untrusted phase started (as PID 1 of the container: every other process),
# 2. truncate all real file-command files of this step; the action itself never writes env, PATH,
#    state or summary, and writes its outputs only after this.
sweep() {
    local f dir p line st alive deadline
    if [ "$$" = 1 ]; then
        kill -9 -1 2>/dev/null || true
        wait 2>/dev/null || true
        # Wait (at most 5 s) until nothing but this process is left alive; zombies are already dead.
        deadline=$((SECONDS + 5))
        while :; do
            alive=0
            for p in /proc/[0-9]*; do
                p="${p#/proc/}"
                [ "$p" = "$$" ] && continue
                IFS= read -r line < "/proc/$p/stat" 2>/dev/null || continue
                st="${line##*) }"
                st="${st%% *}"
                case "$st" in Z|X) ;; *) alive=1 ;; esac
            done
            if [ "$alive" = 0 ] || [ "$SECONDS" -ge "$deadline" ]; then break; fi
            kill -9 -1 2>/dev/null || true
            sleep 0.1
        done
    fi
    for f in "$real_output" "$real_env" "$real_path" "$real_state" "$real_summary"; do
        if [ -n "$f" ] && [ -f "$f" ]; then : > "$f"; fi
    done
    if [ -n "$real_output" ]; then
        dir="$(dirname "$real_output")"
        if [ "$(basename "$dir")" = file_commands ]; then
            for f in "$dir"/*; do
                if [ -f "$f" ]; then : > "$f"; fi
            done
        fi
    fi
}

finished=""
cleanup_on_exit() { # aborted runs (set -e) must not leave scan writes behind either
    if [ -z "$finished" ]; then sweep; fi
}
trap cleanup_on_exit EXIT

# Last action of verify mode: exactly two validated lines to the real $GITHUB_OUTPUT, then exit.
finish() { # exit-code result failures
    local code="$1" result="$2" failures="$3"
    case "$result" in pass|fail|inconclusive) ;; *) result=inconclusive; failures=0; code=2 ;; esac
    [[ "$failures" =~ ^[0-9]{1,6}$ ]] || { failures=0; result=inconclusive; code=2; }
    sweep
    finished=1
    if [ -n "$real_output" ]; then
        printf 'result=%s\nfailures=%s\n' "$result" "$failures" >> "$real_output"
    fi
    exit "$code"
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
        # ts-scan 2.0.0 prints "Transfer failed" and still exits 0 on HTTP errors (a refused connection
        # exits 1 by itself). The output is kept to catch the first case; the nonzero exit the second.
        upload_log="$(umask 077 && mktemp -d)/upload.log"
        TS_UPLOAD_API_KEY="$upload_key" fenced ts-scan upload --project-name "$PROJECT_NAME" "$SCAN_FILE" 2>&1 \
            | tee "$upload_log"
        if grep -q 'Transfer failed' "$upload_log"; then
            echo "Error: ts-scan upload reported 'Transfer failed' (it exited 0 anyway)"
            exit 1
        fi
    else
        echo "Error: scan produced no result file"
        exit 1
    fi
    unset upload_key
    sweep
    finished=1
    echo "...end (upload completed)"
    ;;

verify)
    # No API key is needed or read in this mode (it was dropped by the re-exec above).
    upload_key=""
    inconclusive() {
        echo "...inconclusive: $1"
        finish 2 inconclusive 0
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
    # The checker writes its verdict to a file that did not exist during the scan.
    verdict_dir="$(umask 077 && mktemp -d)"
    verdict="$verdict_dir/verdict"
    rc=0
    # Isolated mode (-I): neither the current directory (the untrusted workspace) nor PYTHON* variables
    # reach sys.path, so planted json.py or tsverify/ files cannot run.
    GITHUB_OUTPUT="$verdict" env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP "${PYTHON:-python3}" -I -c \
        'import sys; sys.path.insert(0, sys.argv[1]); from tsverify.__main__ import main; sys.exit(main(sys.argv[2:]))' \
        "$LIB_DIR" --payload "$PAYLOAD" --scan "$SCAN_FILE" --workspace "${GITHUB_WORKSPACE:-$(pwd)}" || rc=$?
    # The exit code decides; the file may only confirm it (strict whitelist) and supply the count.
    case "$rc" in 0) expect=pass ;; 1) expect=fail ;; *) expect=inconclusive ;; esac
    got="$(grep -E '^result=(pass|fail|inconclusive)$' "$verdict" 2>/dev/null | tail -n 1 || true)"
    count="$(grep -E '^failures=[0-9]{1,6}$' "$verdict" 2>/dev/null | tail -n 1 || true)"
    if [ "$expect" != inconclusive ] && { [ "$got" != "result=$expect" ] || [ -z "$count" ]; }; then
        echo "...checker verdict does not match its exit code ($rc)"
        expect=inconclusive
    fi
    if [ "$expect" = inconclusive ]; then
        echo "...end (inconclusive)"
        finish 2 inconclusive 0
    fi
    echo "...end ($expect)"
    finish "$rc" "$expect" "${count#failures=}"
    ;;

*)
    echo "Error: unknown mode '$MODE' (use upload or verify)"
    exit 1
    ;;
esac
