import json

from bench import scoring


def test_metrics_values():
    m = scoring.metrics(80, 20, 20)
    assert round(m["precision"], 2) == 0.8 and round(m["recall"], 2) == 0.8 and round(m["f1"], 2) == 0.8


def test_untested_is_not_true_negative_and_fp_unknown_by_default():
    sc = scoring.score([("SQL injection", True), ("XSS", False)])
    assert sc["fp_measured"] is False and sc["overall"]["fn"] == 1


def test_regression_detects_lost_detection(tmp_path):
    d = tmp_path / "b"
    d.mkdir()
    (d / "t.json").write_text(json.dumps({"found": {"a": True, "b": True}}))
    lines = scoring.regress("t", {"a": True, "b": False}, str(d))
    assert any(l.startswith("REGRESSION") and "b" in l for l in lines)
    assert any("no regression" in l for l in scoring.regress("t", {"a": True, "b": True}, str(d)))
