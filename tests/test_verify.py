"""Unit tests for the verify check (pure function, no ts-scan needed)."""
import json
from pathlib import Path

import pytest

from tsverify import collect_components, verify, load_scan, ScanError

FX = Path(__file__).parent / "fixtures"


def dep(key, versions, children=()):
    typ, _, name = key.partition(":")
    return {"name": name, "type": typ, "key": key, "versions": list(versions),
            "dependencies": list(children), "meta": {}}


def scan(*deps):
    return [{"module": "m", "moduleId": "x", "dependencies": list(deps)}]


def change(pkg="lodash", eco="npm", target="4.17.21", target_max=None, adv=None, **kw):
    c = {"package": pkg, "ecosystem": eco, "installed": "4.17.20", "target": target,
         "targetMax": target_max,
         "advisories": adv if adv is not None else [{"id": "CVE-1", "affected": "<4.17.21", "fixed": ["4.17.21"]}]}
    c.update(kw)
    return c


def run(changes, comps):
    return verify({"changes": changes}, collect_components(comps))


def test_pass():
    r = run([change()], scan(dep("npm:lodash", ["4.17.21"])))
    assert r.result == "pass" and r.failures == []


def test_below_target():
    r = run([change(adv=[])], scan(dep("npm:lodash", ["4.17.20"])))
    assert r.result == "fail" and r.failures[0].rule == "below-target"
    assert r.failures[0].resolved == ["4.17.20"]


def test_above_target_max():
    r = run([change(target="1.0.0", target_max="2.0.0", adv=[])], scan(dep("npm:lodash", ["3.0.0"])))
    assert [f.rule for f in r.failures] == ["above-target-max"]


def test_target_max_null_is_unbounded():
    r = run([change(target_max=None, adv=[])], scan(dep("npm:lodash", ["99.0.0"])))
    assert r.result == "pass"


def test_still_affected_range():
    r = run([change(target="1.0.0", adv=[{"id": "CVE-9", "affected": ">=4.0.0, <4.17.21"}])],
            scan(dep("npm:lodash", ["4.17.20"])))
    assert r.result == "fail"
    assert any(f.rule == "still-affected" and "CVE-9" in f.detail for f in r.failures)


def test_affected_list_is_or_and_comma_is_and():
    adv = [{"id": "A", "affected": ["<1.0.0", ">=3.0.0, <3.5.0"]}]
    assert run([change(target="0.0.1", adv=adv)], scan(dep("npm:lodash", ["3.4.0"]))).result == "fail"
    assert run([change(target="0.0.1", adv=adv)], scan(dep("npm:lodash", ["2.0.0"]))).result == "pass"
    assert run([change(target="0.0.1", adv=adv)], scan(dep("npm:lodash", ["3.5.0"]))).result == "pass"


def test_multiple_resolved_versions_all_must_pass():
    tree = scan(dep("npm:a", ["1.0.0"], [dep("npm:lodash", ["4.17.21"])]), dep("npm:lodash", ["4.17.20"]))
    r = run([change()], tree)
    assert r.result == "fail"
    assert r.failures[0].resolved == ["4.17.20", "4.17.21"]


def test_multiple_resolved_versions_all_ok():
    tree = scan(dep("npm:a", ["1.0.0"], [dep("npm:lodash", ["4.17.21"])]), dep("npm:lodash", ["4.18.0"]))
    assert run([change()], tree).result == "pass"


def test_removed_package_unresolved_by_default():
    r = run([change()], scan(dep("npm:other", ["1.0.0"])))
    assert r.result == "fail" and r.failures[0].rule == "unresolved"


def test_removed_package_acceptable_when_allowed():
    r = run([change(allowRemoval=True)], scan(dep("npm:other", ["1.0.0"])))
    assert r.result == "pass"


def test_package_without_version_is_unresolved():
    r = run([change()], scan(dep("npm:lodash", [])))
    assert r.failures[0].rule == "unresolved"


def test_unparsable_version():
    r = run([change()], scan(dep("npm:lodash", ["not a version"])))
    assert r.result == "fail" and r.failures[0].rule == "unparsable-version"


def test_unparsable_range_fails():
    r = run([change(adv=[{"id": "X", "affected": "<<<"}])], scan(dep("npm:lodash", ["4.17.21"])))
    assert r.failures[0].rule == "unparsable-range"


def test_empty_payload():
    assert verify({"changes": []}, collect_components(scan())).result == "pass"
    assert verify({}, collect_components(scan())).result == "pass"


def test_payload_must_be_object():
    with pytest.raises(ScanError):
        verify([], collect_components(scan()))


def test_npm_semver_prerelease_below_release():
    r = run([change(target="2.0.0", adv=[])], scan(dep("npm:lodash", ["2.0.0-rc.1"])))
    assert r.failures[0].rule == "below-target"


def test_npm_semver_numeric_not_lexical():
    assert run([change(target="4.9.0", adv=[])], scan(dep("npm:lodash", ["4.10.0"]))).result == "pass"


def test_pypi_pep440_and_name_normalisation():
    c = change(pkg="Requests_Extra", eco="pip", target="2.33.0",
               adv=[{"id": "G", "affected": "<2.33.0"}])
    assert run([c], scan(dep("pypi:requests-extra", ["2.33.0"]))).result == "pass"
    assert run([c], scan(dep("pypi:requests-extra", ["2.32.5"]))).result == "fail"


def test_pypi_prerelease_and_post():
    c = change(pkg="x", eco="pypi", target="1.0", adv=[])
    assert run([c], scan(dep("pypi:x", ["1.0rc1"]))).failures[0].rule == "below-target"
    assert run([c], scan(dep("pypi:x", ["1.0.post1"]))).result == "pass"


def test_pypi_unparsable():
    c = change(pkg="x", eco="pypi", target="1.0", adv=[])
    assert run([c], scan(dep("pypi:x", ["foo!"]))).failures[0].rule == "unparsable-version"


def test_maven_numeric_comparator():
    c = change(pkg="org.apache.logging.log4j:log4j-core", eco="maven", target="2.17.1",
               adv=[{"id": "CVE-2021-44228", "affected": ">=2.0, <2.15.0"}])
    tree = collect_components(load_scan(FX / "scan-maven-synthetic.json"))
    r = verify({"changes": [c]}, tree)
    assert r.result == "fail" and {f.rule for f in r.failures} == {"below-target", "still-affected"}


def test_maven_qualifiers():
    c = change(pkg="g:a", eco="maven", target="1.0", adv=[])
    assert run([c], scan(dep("maven:g:a", ["1.0.0.Final"]))).result == "pass"
    assert run([c], scan(dep("maven:g:a", ["1.0-SNAPSHOT"]))).failures[0].rule == "below-target"
    assert run([c], scan(dep("maven:g:a", ["1.0.1"]))).result == "pass"


def test_maven_match_by_purl():
    c = change(pkg="log4j-core", eco="maven", purl="pkg:maven/org.apache.logging.log4j/log4j-core", target="2.17.1", adv=[])
    tree = collect_components(load_scan(FX / "scan-maven-synthetic.json"))
    assert verify({"changes": [c]}, tree).failures[0].rule == "below-target"


def test_real_npm_scan_fixture():
    tree = collect_components(load_scan(FX / "scan-npm.json"))
    ok = verify({"changes": [change(target="4.17.20", adv=[])]}, tree)
    assert ok.result == "pass"
    bad = verify({"changes": [change()]}, tree)
    assert bad.result == "fail" and bad.failures[0].resolved == ["4.17.20"]


def test_real_pypi_scan_fixture():
    tree = collect_components(load_scan(FX / "scan-pypi.json"))
    c = change(pkg="requests", eco="pip", target="9.0.0", adv=[])
    assert verify({"changes": [c]}, tree).failures[0].rule == "below-target"
    # declared in the project but not resolvable: no version in the scan result
    c = change(pkg="notinstalled-xyz", eco="pypi", target="1.0", adv=[])
    assert verify({"changes": [c]}, tree).failures[0].rule == "unresolved"


def test_load_scan_errors(tmp_path):
    with pytest.raises(ScanError):
        load_scan(tmp_path / "missing.json")
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    with pytest.raises(ScanError):
        load_scan(p)
    p.write_text('{"a": 1}')
    with pytest.raises(ScanError):
        load_scan(p)
    p.write_text("[]")
    with pytest.raises(ScanError):  # no modules at all: scan found nothing, never a pass
        load_scan(p)
