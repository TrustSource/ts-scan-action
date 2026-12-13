"""python -m tsverify --payload FILE --scan FILE  ->  exit 0 pass, 1 fail, 2 inconclusive."""
import argparse
import json
import os
import sys

from .check import ScanError, collect_components, load_scan, verify


def _out(result: str, failures: int):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a") as fp:
            fp.write(f"result={result}\nfailures={failures}\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tsverify")
    ap.add_argument("--payload", required=True)
    ap.add_argument("--scan", required=True)
    a = ap.parse_args(argv)
    try:
        try:
            with open(a.payload) as fp:
                payload = json.load(fp)
        except (OSError, ValueError) as e:
            raise ScanError(f"payload unreadable: {e}") from e
        res = verify(payload, collect_components(load_scan(a.scan)))
    except ScanError as e:
        print(f"inconclusive: {e}")
        _out("inconclusive", 0)
        return 2
    for f in res.failures:
        print(f"FAIL {f}")
    n = len(res.failures)
    print(f"result={res.result} failures={n}")
    _out(res.result, n)
    return 0 if res.result == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
