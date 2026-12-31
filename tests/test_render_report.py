from scripts.render_report import render_html, render_markdown, render_prometheus


def _sample(host: str, phase: str, score: float, reason: str = "") -> dict:
    return {
        "schema_version": "1.0",
        "run_id": f"run-{phase}",
        "phase": phase,
        "timestamp": "2026-12-31T22:00:00Z",
        "host": host,
        "group": "proxy_nodes",
        "os": "Ubuntu 22.04 LTS",
        "summary": {
            "score": score,
            "passed_weight": 35,
            "applicable_weight": 85,
            "counts": {"PASS": 6, "FAIL": 9, "WARN": 0, "MANUAL": 4, "EXCEPTION": 1},
        },
        "checks": [
            {
                "id": "BL-NET-04",
                "domain": "NET",
                "title": "Proxy TLS",
                "severity": "MEDIUM",
                "weight": 3,
                "mode": "EXCEPTION",
                "status": "EXCEPTION",
                "expected": "TLS enabled",
                "actual": "BasicAuth HTTP",
                "evidence": "policy",
                "reason": reason,
            }
        ],
    }


def test_render_markdown_includes_before_after_delta():
    md = render_markdown([_sample("proxy-01", "before", 40.0)], [_sample("proxy-01", "after", 100.0)])
    assert "proxy-01" in md
    assert "40.0" in md and "100.0" in md and "+60.0" in md


def test_render_html_is_self_contained_and_escapes_xss():
    html = render_html([_sample("proxy-01", "before", 40.0, '<script>alert("x")</script>')], None)
    assert 'src="http' not in html and 'href="http' not in html and "@import" not in html
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "<svg" in html


def test_render_prometheus_escapes_labels():
    host = _sample('proxy-"01"\\a\nb', "after", 100.0)
    prom = render_prometheus([host])
    assert 'linux_baseline_score{host="proxy-\\"01\\"\\\\a\\nb",group="proxy_nodes",phase="after"} 100.0' in prom
    assert "linux_baseline_check_status{" in prom


def test_render_prometheus_groups_metric_families_across_hosts():
    prom = render_prometheus([_sample("proxy-01", "after", 90.0), _sample("proxy-02", "after", 100.0)])
    score_lines = [ln for ln in prom.splitlines() if ln.startswith("linux_baseline_score{")]
    idx_first_score = prom.splitlines().index(score_lines[0])
    idx_second_score = prom.splitlines().index(score_lines[1])
    assert idx_second_score == idx_first_score + 1


def test_load_run_dir_fails_on_missing_directory(tmp_path):
    import pytest
    from scripts.render_report import _load_run_dir

    with pytest.raises(FileNotFoundError):
        _load_run_dir(tmp_path / "does-not-exist")
