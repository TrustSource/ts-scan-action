"""python -m tsverify --payload FILE --scan FILE [--workspace DIR]
exit 0 pass, 1 fail, 2 inconclusive (anything that is not a clear pass or fail)."""
import argparse
import os
import secrets
import sys

try:
    from .check import ScanError, clean, collect_components, load_scan, read_json, verify
    _IMPORT_ERROR = None
except Exception as _e:  # a broken install must not look like a plain "fail" (exit 1)
    _IMPORT_ERROR = _e


def _out(result: str, failures: int):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a") as fp:
            fp.write(f"result={result}\nfailures={failures}\n")


def _inside(path: str, workspace: str) -> bool:
    ws = os.path.realpath(workspace)
    p = os.path.realpath(path)
    return p == ws or p.startswith(ws.rstrip(os.sep) + os.sep)


def _fenced(lines):
    """Print lines that contain untrusted values between ::stop-commands:: and its resume token,
    so the runner cannot interpret them as workflow commands (they are also sanitised)."""
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}")
    for line in lines:
        print(line)
    print(f"::{token}::")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tsverify")
    ap.add_argument("--payload", required=True)
    ap.add_argument("--scan", required=True)
    ap.add_argument("--workspace", help="the payload must resolve to a path inside this directory")
    a = ap.parse_args(argv)
    if _IMPORT_ERROR is not None:
        print(f"inconclusive: checker not importable: {type(_IMPORT_ERROR).__name__}")
        _out("inconclusive", 0)
        return 2
    try:
        if a.workspace and not _inside(a.payload, a.workspace):
            raise ScanError("payload path is outside the workspace")
        payload = read_json(a.payload, "payload")
        res = verify(payload, collect_components(load_scan(a.scan)))
    except ScanError as e:
        _fenced([f"inconclusive: {clean(e)}"])
        _out("inconclusive", 0)
        return 2
    except Exception as e:  # incl. RecursionError, MemoryError: never a pass, never a plain fail
        _fenced([f"inconclusive: internal error {type(e).__name__}"])
        _out("inconclusive", 0)
        return 2
    n = len(res.failures)
    _fenced([f"FAIL {f}" for f in res.failures] + [f"result={res.result} failures={n}"])
    _out(res.result, n)
    return 0 if res.result == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
