"""Second sample site (aegis/lab/club.py): every planted flaw must be found on the weak copy, and none of them on the repaired copy."""
import pytest

from aegis.lab.club import CLUB_FLAWS, scan_club


@pytest.fixture(scope="module")
def weak():
    return scan_club("vulnerable")[0]


@pytest.fixture(scope="module")
def repaired():
    return scan_club("secure")[0]


def _rules(wa):
    return [f.rule_id for f in wa.findings]


def test_every_planted_flaw_is_found(weak):
    r = _rules(weak)
    assert not [k for k in CLUB_FLAWS if not any(x.startswith(k) for x in r)], sorted(set(r))


def test_the_repaired_copy_raises_none_of_them(repaired):
    assert not [x for x in _rules(repaired) if any(x.startswith(k) for k in CLUB_FLAWS)]


def test_no_step_failed_silently(weak, repaired):
    for wa in (weak, repaired):
        bad = [(c.id, c.status, c.detail) for c in wa.checks if c.id in ("credentials", "multi-step", "every-mode", "known-products", "stateful", "param-probes") and (c.status != "executed" or "FAILED" in str(c.detail))]
        assert not bad


def test_leaked_lines_and_passwords_are_not_stored(weak):
    blob = " ".join(str(vars(f)) for f in weak.findings)
    assert "Sample-Pass-" not in blob and "Harimau-Bukit" not in blob and "sample-not-a-real-key" not in blob


def test_without_approval_nothing_is_sent():
    wa, srv = scan_club("vulnerable", write=False)
    assert set(srv.state.users) == {"aina", "badrul"} and len(srv.state.notes) == 1
    assert not any(x.startswith(("access:bola-write", "auth:accepts", "probe:xxe", "flow:")) for x in _rules(wa))
