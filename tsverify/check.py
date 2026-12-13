"""Pure check: payload changes vs. components resolved by `ts-scan scan -o` (format ts).

Scan structure (ts-scan 2.0.0, see tests/fixtures/scan-*.json): a JSON list of modules,
each {module, moduleId, dependencies:[dep]}; a dep is {name, type, key, versions:[...],
meta:{purl}, dependencies:[dep]}. Packages can occur many times in the tree, so all
versions of a package are collected.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from .versions import VersionError, canonical_ecosystem, in_range, parse


MAX_FILE_BYTES = 10 * 1024 * 1024
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def clean(value, limit: int = 200) -> str:
    """Make an untrusted value safe for the log: no control characters (so no extra lines),
    no leading `::` (workflow command), at most `limit` characters."""
    s = _CONTROL.sub("?", str(value))
    if len(s) > limit:
        s = s[:limit - 3] + "..."
    if s.startswith("::"):
        s = "?" + s[1:]
    return s


def read_json(path, what: str):
    try:
        if Path(path).stat().st_size > MAX_FILE_BYTES:
            raise ScanError(f"{what} larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        return json.loads(Path(path).read_text())
    except ScanError:
        raise
    except (OSError, ValueError, RecursionError) as e:
        raise ScanError(f"{what} unreadable: {type(e).__name__}") from e


class ScanError(Exception):
    """Scan or payload unavailable or unusable: the verdict is inconclusive, never pass."""


@dataclass
class Failure:
    package: str
    resolved: list
    rule: str
    detail: str = ""

    def __str__(self):
        res = ", ".join(clean(v, 128) for v in self.resolved) if self.resolved else "none"
        return (f"{clean(self.package)}: resolved [{res}]: {clean(self.rule)}"
                + (f" ({clean(self.detail)})" if self.detail else ""))


@dataclass
class Result:
    result: str  # pass | fail
    failures: list = field(default_factory=list)


def _norm(name: str, eco: str) -> str:
    n = (name or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if eco == "pypi" else n


def load_scan(path) -> list:
    data = read_json(path, "scan result")
    if not isinstance(data, list) or not data or not all(isinstance(m, dict) and "dependencies" in m for m in data):
        raise ScanError("scan result has no modules (unexpected structure or empty scan)")
    return data


def _purl_parts(purl: str):
    m = re.match(r"^pkg:([^/]+)/(.+?)(?:@([^?#]+))?(?:[?#].*)?$", purl or "")
    if not m:
        return None
    return m.group(1), unquote(m.group(2)), m.group(3)


def collect_components(modules: list) -> dict:
    """Return {(ecosystem, normalised name): set(versions)} for the whole tree.

    Each component is indexed under its key name (`type:name`, for maven `group:artifact`),
    its plain name and its purl name (`group/artifact`, also as `group:artifact`).
    """
    index: dict = {}

    def add(eco, name, versions):
        index.setdefault((eco, _norm(name, eco)), set()).update(versions)

    def walk(deps):
        for d in deps or []:
            eco = canonical_ecosystem(d.get("type", ""))
            versions = {v for v in d.get("versions", []) if isinstance(v, str) and v.strip()}
            names = set()
            key = d.get("key", "")
            if key.startswith(d.get("type", "") + ":"):
                names.add(key.split(":", 1)[1])
            if d.get("name"):
                names.add(d["name"])
            parts = _purl_parts((d.get("meta") or {}).get("purl", ""))
            if parts:
                names.add(parts[1])
                names.add(parts[1].replace("/", ":"))
            for n in names:
                add(eco, n, versions)
            walk(d.get("dependencies"))

    for m in modules:
        walk(m.get("dependencies"))
    return index


def _lookup(index, change):
    eco = canonical_ecosystem(change.get("ecosystem", ""))
    cands = [change.get("package", "")]
    parts = _purl_parts(change.get("purl", ""))
    if parts:
        cands += [parts[1], parts[1].replace("/", ":")]
    found, seen = set(), False
    for c in cands:
        if not c:
            continue
        hit = index.get((eco, _norm(c, eco)))
        if hit is not None:
            seen = True
            found |= hit
    return seen, found


def _sort(versions, eco):
    try:
        return sorted(versions, key=lambda s: parse(s, eco))
    except VersionError:
        return sorted(versions)


def verify(payload, index: dict) -> Result:
    if not isinstance(payload, dict):
        raise ScanError("payload is not a JSON object")
    changes = payload.get("changes")
    if not isinstance(changes, list) or not changes:
        raise ScanError("payload.changes is missing, not a list or empty")
    if not index:
        raise ScanError("scan contains no components")
    failures: list = []
    for ch in changes:
        if not isinstance(ch, dict) or not ch.get("package"):
            raise ScanError("payload change without package")
        advisories = ch.get("advisories") or []
        if not isinstance(advisories, list) or not all(isinstance(a, dict) for a in advisories):
            raise ScanError("payload advisories must be a list of objects")
        eco = canonical_ecosystem(ch.get("ecosystem", ""))
        pkg = ch["package"]
        seen, versions = _lookup(index, ch)
        resolved = _sort(versions, eco)
        if not resolved:
            if seen or not ch.get("allowRemoval", False):
                failures.append(Failure(pkg, [], "unresolved",
                                        "no resolved version in the scan" if seen else "package not in the resolved tree"))
            continue
        parsed, bad = [], []
        for s in resolved:
            try:
                parsed.append((s, parse(s, eco)))
            except VersionError:
                bad.append(s)
        if bad:
            failures.append(Failure(pkg, resolved, "unparsable-version", ", ".join(bad)))
        try:
            target = parse(ch["target"], eco) if ch.get("target") else None
            tmax = parse(ch["targetMax"], eco) if ch.get("targetMax") else None
        except VersionError as e:
            failures.append(Failure(pkg, resolved, "unparsable-version", f"payload bound: {e}"))
            continue
        for s, v in parsed:
            if target is not None and v < target:
                failures.append(Failure(pkg, resolved, "below-target", f"{s} < {ch['target']}"))
            if tmax is not None and v > tmax:
                failures.append(Failure(pkg, resolved, "above-target-max", f"{s} > {ch['targetMax']}"))
        for adv in advisories:
            affected = adv.get("affected")
            if not affected:
                failures.append(Failure(pkg, resolved, "unparsable-range", f"{adv.get('id', '?')}: no affected range"))
                continue
            try:
                hits = [s for s, v in parsed if in_range(v, affected, eco)]
            except VersionError as e:
                failures.append(Failure(pkg, resolved, "unparsable-range", f"{adv.get('id', '?')}: {e}"))
                continue
            if hits:
                failures.append(Failure(pkg, resolved, "still-affected",
                                        f"{adv.get('id', '?')} affected {adv['affected']} matches {', '.join(hits)}"))
    return Result("fail" if failures else "pass", failures)
