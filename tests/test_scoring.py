import json
from pathlib import Path

from scripts.baseline_lib import compute_summary, evaluate_host


def test_compute_summary_excludes_manual_and_exception():
    checks = [
        {"severity": "CRITICAL", "weight": 10, "status": "PASS"},
        {"severity": "HIGH", "weight": 5, "status": "FAIL"},
        {"severity": "MEDIUM", "weight": 3, "status": "WARN"},
        {"severity": "CRITICAL", "weight": 10, "status": "MANUAL"},
        {"severity": "MEDIUM", "weight": 3, "status": "EXCEPTION"},
    ]
    s = compute_summary(checks)
    assert s["passed_weight"] == 10
    assert s["applicable_weight"] == 18
    assert s["score"] == 55.6
    assert s["counts"] == {"PASS": 1, "FAIL": 1, "WARN": 1, "MANUAL": 1, "EXCEPTION": 1}


def test_compute_summary_handles_zero_denominator():
    checks = [{"severity": "MEDIUM", "weight": 3, "status": "EXCEPTION"}]
    s = compute_summary(checks)
    assert s["score"] == 0.0
    assert s["applicable_weight"] == 0


def test_evaluate_host_covers_all_20_checks_and_missing_sshd_keys():
    fixture = json.loads(Path("tests/fixtures/ubuntu22_before.json").read_text(encoding="utf-8"))
    policy = {"allowed_tcp_ports": [22, 23128], "proxy_exception_review_date": "2027-03-31"}
    result = evaluate_host(fixture, policy, "run-1", "before", "2026-12-31T22:00:00Z")
    assert len(result["checks"]) == 20
    ids = {c["id"] for c in result["checks"]}
    assert "BL-SSH-01" in ids and "BL-OPS-02" in ids
    assert result["summary"]["counts"]["EXCEPTION"] == 1
    assert result["summary"]["score"] < 50.0


def test_evaluate_host_debian13_after_scores_100_on_applicable_checks():
    fixture = json.loads(Path("tests/fixtures/debian13_after.json").read_text(encoding="utf-8"))
    policy = {"allowed_tcp_ports": [22, 23128], "proxy_exception_review_date": "2027-03-31"}
    result = evaluate_host(fixture, policy, "run-2", "after", "2026-12-31T23:00:00Z")
    assert len(result["checks"]) == 20
    assert result["summary"]["score"] == 100.0
    assert result["summary"]["counts"]["FAIL"] == 0


def test_evaluate_host_control_node_marks_proxy_tls_not_applicable():
    fixture = json.loads(Path("tests/fixtures/debian13_after.json").read_text(encoding="utf-8"))
    fixture["host"] = "ctrl-01"
    fixture["group"] = "control_nodes"
    fixture["listening_ports_raw"] = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    fixture["proxy_probe_code"] = ""
    policy = {"allowed_tcp_ports": [22], "proxy_exception_review_date": "2027-03-31"}
    result = evaluate_host(fixture, policy, "run-3", "after", "2026-12-31T23:00:00Z")
    tls_check = next(c for c in result["checks"] if c["id"] == "BL-NET-04")
    assert tls_check["status"] == "EXCEPTION"
    assert "control" in tls_check["reason"].lower()
