"""Render baseline audit JSON runs to Markdown, single-file HTML, and Prometheus textfile."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

STATUS_TO_METRIC: dict[str, float] = {
    "PASS": 1.0,
    "WARN": 0.5,
    "FAIL": 0.0,
    "MANUAL": -1.0,
    "EXCEPTION": -1.0,
}

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _parse_iso_ts(ts: str) -> int:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _pair_hosts(
    before_hosts: list[dict[str, Any]],
    after_hosts: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    after_map = {h["host"]: h for h in (after_hosts or [])}
    before_map = {h["host"]: h for h in before_hosts}
    ordered_names = list(before_map.keys()) + [k for k in after_map if k not in before_map]
    rows: list[dict[str, Any]] = []
    for name in ordered_names:
        b = before_map.get(name)
        a = after_map.get(name)
        b_score = float(b["summary"]["score"]) if b else None
        a_score = float(a["summary"]["score"]) if a else None
        delta = round(a_score - b_score, 1) if (b_score is not None and a_score is not None) else None
        active = a or b
        counts = active["summary"]["counts"] if active else {}
        before_checks = {c["id"]: c for c in (b["checks"] if b else [])}
        after_checks = {c["id"]: c for c in (a["checks"] if a else [])}
        check_ids = list(before_checks.keys()) + [k for k in after_checks if k not in before_checks]
        diffs = []
        for cid in check_ids:
            bc = before_checks.get(cid)
            ac = after_checks.get(cid)
            ref = ac or bc
            diffs.append({
                "id": cid,
                "domain": ref["domain"],
                "title": ref["title"],
                "severity": ref["severity"],
                "mode": ref["mode"],
                "before_status": bc["status"] if bc else "-",
                "after_status": ac["status"] if ac else "-",
                "actual": ref["actual"],
                "reason": ref.get("reason", ""),
                "changed": bool(bc and ac and bc["status"] != ac["status"]),
            })
        rows.append({
            "host": name,
            "group": active["group"] if active else "",
            "os": active.get("os", "unknown") if active else "unknown",
            "before_score": b_score,
            "after_score": a_score,
            "delta": delta,
            "counts": counts,
            "checks": diffs,
        })
    return rows


def render_markdown(
    before_hosts: list[dict[str, Any]],
    after_hosts: list[dict[str, Any]] | None = None,
) -> str:
    rows = _pair_hosts(before_hosts, after_hosts)
    has_after = bool(after_hosts)
    lines = ["# Linux Security Baseline Report", ""]
    if has_after:
        lines.append("| Host | Group | OS | Before | After | Delta | PASS | FAIL | MANUAL | EXCEPTION |")
        lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for r in rows:
            b_str = f"{r['before_score']:.1f}" if r["before_score"] is not None else "-"
            a_str = f"{r['after_score']:.1f}" if r["after_score"] is not None else "-"
            d_str = f"{r['delta']:+.1f}" if r["delta"] is not None else "-"
            c = r["counts"]
            lines.append(
                f"| `{r['host']}` | `{r['group']}` | {r['os']} | {b_str} | {a_str} | {d_str} "
                f"| {c.get('PASS', 0)} | {c.get('FAIL', 0)} | {c.get('MANUAL', 0)} | {c.get('EXCEPTION', 0)} |"
            )
    else:
        lines.append("| Host | Group | OS | Score | PASS | FAIL | WARN | MANUAL | EXCEPTION |")
        lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for r in rows:
            b_str = f"{r['before_score']:.1f}" if r["before_score"] is not None else "-"
            c = r["counts"]
            lines.append(
                f"| `{r['host']}` | `{r['group']}` | {r['os']} | {b_str} "
                f"| {c.get('PASS', 0)} | {c.get('FAIL', 0)} | {c.get('WARN', 0)} "
                f"| {c.get('MANUAL', 0)} | {c.get('EXCEPTION', 0)} |"
            )

    lines.extend(["", "## Check Details", ""])
    for r in rows:
        lines.append(f"### `{r['host']}`")
        lines.append("")
        if has_after:
            lines.append("| ID | Domain | Severity | Mode | Before | After | Actual / Notes |")
            lines.append("| :--- | :--- | :--- | :--- | :---: | :---: | :--- |")
            for chk in r["checks"]:
                note = (chk["reason"] or chk["actual"]).replace("|", "\\|")
                lines.append(
                    f"| `{chk['id']}` | {chk['domain']} | {chk['severity']} | {chk['mode']} "
                    f"| {chk['before_status']} | {chk['after_status']} | {note} |"
                )
        else:
            lines.append("| ID | Domain | Severity | Mode | Status | Actual / Notes |")
            lines.append("| :--- | :--- | :--- | :--- | :---: | :--- |")
            for chk in r["checks"]:
                note = (chk["reason"] or chk["actual"]).replace("|", "\\|")
                lines.append(
                    f"| `{chk['id']}` | {chk['domain']} | {chk['severity']} | {chk['mode']} "
                    f"| {chk['before_status']} | {note} |"
                )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_html(
    before_hosts: list[dict[str, Any]],
    after_hosts: list[dict[str, Any]] | None = None,
) -> str:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")
    rows = _pair_hosts(before_hosts, after_hosts)
    return template.render(rows=rows, has_after=bool(after_hosts))


def render_prometheus(hosts: list[dict[str, Any]]) -> str:
    lines = [
        "# HELP linux_baseline_score Weighted compliance score (0-100, excluding MANUAL/EXCEPTION).",
        "# TYPE linux_baseline_score gauge",
    ]
    for h in hosts:
        host_lbl = _escape_prom_label(str(h["host"]))
        group_lbl = _escape_prom_label(str(h.get("group", "")))
        phase_lbl = _escape_prom_label(str(h.get("phase", "")))
        score = float(h["summary"]["score"])
        lines.append(
            f'linux_baseline_score{{host="{host_lbl}",group="{group_lbl}",phase="{phase_lbl}"}} {score:.1f}'
        )

    lines.extend([
        "# HELP linux_baseline_check_status Check status (1=PASS, 0.5=WARN, 0=FAIL, -1=MANUAL/EXCEPTION).",
        "# TYPE linux_baseline_check_status gauge",
    ])
    for h in hosts:
        host_lbl = _escape_prom_label(str(h["host"]))
        for chk in h.get("checks", []):
            cid = _escape_prom_label(str(chk["id"]))
            sev = _escape_prom_label(str(chk["severity"]))
            mode = _escape_prom_label(str(chk["mode"]))
            val = STATUS_TO_METRIC.get(chk["status"], -1.0)
            lines.append(
                f'linux_baseline_check_status{{host="{host_lbl}",check_id="{cid}",severity="{sev}",mode="{mode}"}} {val:.1f}'
            )

    lines.extend([
        "# HELP linux_baseline_checks_total Number of checks per status.",
        "# TYPE linux_baseline_checks_total gauge",
    ])
    for h in hosts:
        host_lbl = _escape_prom_label(str(h["host"]))
        for status, count in h["summary"].get("counts", {}).items():
            st_lbl = _escape_prom_label(str(status))
            lines.append(
                f'linux_baseline_checks_total{{host="{host_lbl}",status="{st_lbl}"}} {int(count)}'
            )

    lines.extend([
        "# HELP linux_baseline_last_run_timestamp_seconds Unix timestamp of audit run.",
        "# TYPE linux_baseline_last_run_timestamp_seconds gauge",
    ])
    for h in hosts:
        host_lbl = _escape_prom_label(str(h["host"]))
        ts = _parse_iso_ts(str(h.get("timestamp", "")))
        lines.append(f'linux_baseline_last_run_timestamp_seconds{{host="{host_lbl}"}} {ts}')
    return "\n".join(lines) + "\n"


def _load_run_dir(run_dir: Path) -> list[dict[str, Any]]:
    if not run_dir.is_dir():
        raise FileNotFoundError(f"Run directory not found: {run_dir}")
    files = sorted(run_dir.glob("*.json"))
    if not files:
        raise FileNotFoundError(f"No host JSON reports found in: {run_dir}")
    return [json.loads(path.read_text(encoding="utf-8")) for path in files]


def _write_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render Linux baseline audit reports.")
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", type=Path, default=None)
    parser.add_argument("--out-md", type=Path, default=None)
    parser.add_argument("--out-html", type=Path, default=None)
    parser.add_argument("--out-prom", type=Path, default=None)
    args = parser.parse_args(argv)

    before_hosts = _load_run_dir(args.before)
    after_hosts = _load_run_dir(args.after) if args.after else None

    if args.out_md:
        _write_atomic(args.out_md, render_markdown(before_hosts, after_hosts))
    if args.out_html:
        _write_atomic(args.out_html, render_html(before_hosts, after_hosts))
    if args.out_prom:
        _write_atomic(args.out_prom, render_prometheus(after_hosts or before_hosts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
