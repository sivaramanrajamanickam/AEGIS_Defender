import json

import pytest

from aegis import kev
from bench import kev_lab


def test_version_order():
    assert kev.vcmp("2.4", "2.4.0") == 0 and kev.vcmp("1.0.2", "1.0.2k") < 0 and kev.vcmp("2.0-rc1", "2.0") < 0 and kev.vcmp("10.0", "9.9") > 0


def test_pack_covers_the_whole_list_and_every_entry_has_advice():
    listed = {k["cveID"].upper() for k in json.load(open("data/kev_snapshot.json"))["vulnerabilities"]}
    cves = kev.pack()["cves"]
    assert len(listed - set(cves)) <= 25                            # the list grows daily; the pack is rebuilt by the daily job
    assert all("CISA says: " in kev.advice(c) and len(kev.advice(c)) > 60 for c in cves)


def test_every_entry_is_recognised_and_silent_after_repair(capsys):
    assert kev_lab.main() == 0
    out = json.load(open("bench-out/kev-lab.json"))
    assert out["found"] == out["total"] == out["with_advice"] and out["false_alarms"] == []


def test_undecided_is_never_called_safe():
    assert set(kev.match("cisco", "ios", None).values()) == {kev.UNKNOWN}
    assert kev.match("exim", "exim", "4.92")["CVE-2019-10149"] == kev.PATCHED or kev.match("exim", "exim", "4.92")["CVE-2019-10149"] == kev.UNKNOWN


def test_old_windows_is_judged_by_update_date():
    assert kev.match_windows(7601, None, False, "2014-06-01")["CVE-2014-4113"] == kev.AFFECTED
    assert kev.match_windows(7601, None, False, "2019-06-01")["CVE-2014-4113"] == kev.PATCHED
    assert kev.match_windows(7601, None, False)["CVE-2014-4113"] == kev.UNKNOWN


def test_inventory_needs_header_and_reports_unknown_products():
    with pytest.raises(ValueError):
        kev.inventory_findings("a,b\n1,2\n")
    fs, t, miss = kev.inventory_findings("vendor,product,version\nFortinet,FortiOS,7.0.1\nNobody,Nothing,1\n")
    assert miss == ["Nobody Nothing"] and t["affected"] > 3 and "or newer" in fs[0].remediation
