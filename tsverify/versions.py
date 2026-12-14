"""Version parsing and range matching per ecosystem.

Ranges follow the string style of the ts-autofix payload (idea copied from
ts-autofix src/tsautofix/versions.py, not imported):
  "<4.17.21"                       single comparator
  ">=1.0.0, <1.2.3"                comma = AND
  ["<0.2.1", ">=1.0.0, <1.2.3"]    list = OR

Ecosystems
  npm    SemVer 2.0.0 precedence (numeric identifiers numeric, pre-release < release,
         build metadata ignored).
  pypi   PEP 440 via `packaging` (alias: pip).
  maven  Numeric comparator, NOT the full Maven ComparableVersion algorithm. Known
         limits: unknown qualifiers rank below known ones, "sp" and numeric/alpha
         transitions like 1.0-1 vs 1.0.1 are not modelled, qualifier case is ignored.
"""
from __future__ import annotations

import re
from functools import total_ordering
from typing import Iterable

from packaging.version import InvalidVersion, Version as Pep440Version


MAX_LEN = 128  # versions and range clauses; bounds regex work and integer conversion


class VersionError(ValueError):
    pass


def canonical_ecosystem(eco: str) -> str:
    e = (eco or "").strip().lower()
    return {"pip": "pypi", "python": "pypi", "mvn": "maven", "gradle": "maven"}.get(e, e)


@total_ordering
class SemVer:
    _RE = re.compile(r"^[vV=]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")

    def __init__(self, raw: str):
        m = self._RE.match(raw.strip())
        if not m:
            raise VersionError(f"not a semver version: {raw!r}")
        self.core = tuple(int(m.group(i)) for i in (1, 2, 3))
        self.pre = tuple(m.group(4).split(".")) if m.group(4) else None

    def _key(self):
        if self.pre is None:
            return self.core, (1,)
        ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in self.pre)
        return self.core, (0, ids)

    def __eq__(self, o):
        return self._key() == o._key()

    def __lt__(self, o):
        return self._key() < o._key()

    def __hash__(self):
        return hash(self._key())


_QUALIFIER_RANK = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2,
                   "rc": 3, "cr": 3, "snapshot": 4}


@total_ordering
class MavenVersion:
    def __init__(self, raw: str):
        s = raw.strip()
        m = re.match(r"^(\d+(?:\.\d+)*)(?:[.\-_]?([A-Za-z][A-Za-z0-9.\-_]*|\d+))?$", s)
        if not m:
            raise VersionError(f"not a maven version: {raw!r}")
        self.release = tuple(int(p) for p in m.group(1).split("."))
        rest = (m.group(2) or "").lower()
        if rest in ("", "final", "ga", "release"):
            self.pre = None
        elif rest.isdigit():
            self.release = self.release + (int(rest),)  # 1.0-1 treated as 1.0.1 (limit)
            self.pre = None
        else:
            q = re.match(r"^([a-z]+)[.\-_]?(\d*)", rest)
            self.pre = (_QUALIFIER_RANK.get(q.group(1), -1), int(q.group(2) or 0))

    def _key(self):
        rel = list(self.release)
        while rel and rel[-1] == 0:
            rel.pop()
        return tuple(rel), ((1,) if self.pre is None else (0,) + self.pre)

    def __eq__(self, o):
        return self._key() == o._key()

    def __lt__(self, o):
        return self._key() < o._key()

    def __hash__(self):
        return hash(self._key())


def parse(version: str, ecosystem: str):
    if not isinstance(version, str) or not version.strip():
        raise VersionError(f"empty version: {version!r}")
    if len(version) > MAX_LEN:
        raise VersionError(f"version longer than {MAX_LEN} characters")
    try:
        return _parse(version, ecosystem)
    except VersionError:
        raise
    except ValueError as e:  # e.g. integer conversion limit
        raise VersionError(str(e)) from e


def _parse(version: str, ecosystem: str):
    eco = canonical_ecosystem(ecosystem)
    if eco == "pypi":
        try:
            return Pep440Version(version)
        except InvalidVersion as e:
            raise VersionError(str(e)) from e
    if eco == "maven":
        return MavenVersion(version)
    return SemVer(version)  # npm and default


_CMP = re.compile(r"^\s*(<=|>=|<|>|==|=|!=)?\s*(\S+)\s*$")


def _match_one(v, clause: str, ecosystem: str) -> bool:
    if len(clause) > MAX_LEN:
        raise VersionError(f"range clause longer than {MAX_LEN} characters")
    m = _CMP.match(clause)
    if not m:
        raise VersionError(f"bad range clause: {clause!r}")
    op, ver = m.group(1) or "==", parse(m.group(2), ecosystem)
    return {"<": v < ver, "<=": v <= ver, ">": v > ver, ">=": v >= ver,
            "==": v == ver, "=": v == ver, "!=": v != ver}[op]


def in_range(version, ranges: str | Iterable[str], ecosystem: str) -> bool:
    """True if `version` (string or parsed) matches any range (OR); comma-joined clauses are AND."""
    if isinstance(ranges, str):
        ranges = [ranges]
    v = parse(version, ecosystem) if isinstance(version, str) else version
    for rng in ranges:
        if not isinstance(rng, str):
            raise VersionError("range is not a string")
        clauses = [c for c in rng.split(",") if c.strip()]
        if not clauses:
            raise VersionError(f"empty range: {rng!r}")
        if all(_match_one(v, c, ecosystem) for c in clauses):
            return True
    return False
